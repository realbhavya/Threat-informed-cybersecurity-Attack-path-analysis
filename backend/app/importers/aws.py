"""AWS import (read-only): EC2 instances, security groups, IAM instance roles, S3 buckets.

Works against real AWS (read-only credentials) or the Moto emulator: boto3 honours AWS_ENDPOINT_URL.
Model:
  - every instance gets its own zone `aws:<instance-id>` so security-group reachability stays exact;
  - SG ingress from 0.0.0.0/0 -> CAN_REACH from `internet`; from another SG -> from those instances' zones;
    from a CIDR -> from instances whose private IP is inside it;
  - instance role allowed to read a bucket -> (Asset)-[:HAS_ROLE]->(IAMRole)-[:CAN_ACCESS]->(bucket Asset).
Tag instances / buckets with CrownJewel=true and Criticality=1..5.
"""
import fnmatch
import ipaddress
import json
from urllib.parse import unquote

import boto3
from botocore.exceptions import ClientError

from .. import db

ANY_PORT_SPAN = 100  # a rule opening more than this many ports is treated as "any port"
S3_READ = ("s3:GetObject", "s3:ListBucket")


def _tags(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list or []}


def _ports(perm) -> tuple[bool, list[int]]:
    if perm.get("IpProtocol") == "-1" or perm.get("FromPort") in (None, -1):
        return True, []
    lo, hi = perm["FromPort"], perm["ToPort"]
    return (True, []) if hi - lo > ANY_PORT_SPAN else (False, list(range(lo, hi + 1)))


def _allows(doc: dict, action: str, arn: str) -> bool:
    """Allow-only check (ignores Deny / conditions): over-reports access, which is the safe side for attack paths."""
    as_list = lambda v: [v] if isinstance(v, (str, dict)) else v or []
    for s in as_list(doc.get("Statement")):
        if s.get("Effect") != "Allow":
            continue
        if any(fnmatch.fnmatch(action, a) for a in as_list(s.get("Action"))) and \
           any(fnmatch.fnmatch(arn, r) or fnmatch.fnmatch(arn + "/x", r) for r in as_list(s.get("Resource"))):
            return True
    return False


def _role_docs(iam, role: str) -> list[dict]:
    docs = []
    for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
        ver = iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]["DefaultVersionId"]
        docs.append(iam.get_policy_version(PolicyArn=p["PolicyArn"], VersionId=ver)["PolicyVersion"]["Document"])
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        docs.append(iam.get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"])
    return [json.loads(unquote(d)) if isinstance(d, str) else d for d in docs]


def collect(region: str | None = None) -> dict:
    ec2, iam, s3 = (boto3.client(s, region_name=region) for s in ("ec2", "iam", "s3"))
    instances = [i for r in ec2.describe_instances()["Reservations"] for i in r["Instances"]
                 if i["State"]["Name"] == "running"]
    sgs = {g["GroupId"]: g for g in ec2.describe_security_groups()["SecurityGroups"]}
    assets, reach, roles = [], [], []
    sg_members = {}
    for i in instances:
        for g in i.get("SecurityGroups", []):
            sg_members.setdefault(g["GroupId"], []).append(i)

    def aid(i):
        return _tags(i.get("Tags")).get("Name") or i["InstanceId"]

    for i in instances:
        t = _tags(i.get("Tags"))
        zone = f"aws:{i['InstanceId']}"
        ports = set()
        for g in i.get("SecurityGroups", []):
            for perm in sgs[g["GroupId"]].get("IpPermissions", []):
                any_port, plist = _ports(perm)
                ports.update(plist)
                sources = set()
                for r in perm.get("IpRanges", []):
                    net = ipaddress.ip_network(r["CidrIp"])
                    if net.prefixlen == 0:
                        if i.get("PublicIpAddress"):  # an open group on a private address is not internet-facing
                            sources.add("internet")
                    else:
                        sources.update(f"aws:{o['InstanceId']}" for o in instances
                                       if o.get("PrivateIpAddress") and ipaddress.ip_address(o["PrivateIpAddress"]) in net)
                for pair in perm.get("UserIdGroupPairs", []):
                    sources.update(f"aws:{o['InstanceId']}" for o in sg_members.get(pair["GroupId"], []))
                reach += [{"from": s, "to": zone, "any": any_port, "ports": plist} for s in sources if s != zone]
        assets.append({
            "id": aid(i), "zone": zone, "ip": i.get("PrivateIpAddress"), "public_ip": i.get("PublicIpAddress"),
            "instance_id": i["InstanceId"], "crown_jewel": t.get("CrownJewel", "").lower() == "true",
            "criticality": int(t.get("Criticality", 3)), "owner": t.get("Owner") or t.get("owner"),
            "os": "windows" if i.get("Platform") == "windows" else "linux",  # EC2 sets Platform only for Windows
            "imds_v2": i.get("MetadataOptions", {}).get("HttpTokens") == "required",
            "services": sorted(ports),
        })
        prof = i.get("IamInstanceProfile", {}).get("Arn")
        if prof:
            for role in iam.get_instance_profile(InstanceProfileName=prof.split("/")[-1])["InstanceProfile"]["Roles"]:
                roles.append({"asset": aid(i), "role": role["RoleName"], "docs": _role_docs(iam, role["RoleName"])})
    warnings = []
    try:
        reach += _load_balancer_reach(boto3.client("elbv2", region_name=region), instances, sgs)
    except ClientError as e:  # no permission or unsupported: say so, don't report "unreachable" silently
        warnings.append(f"load balancers not read: {e.response['Error']['Code']}")
    buckets = []
    for b in s3.list_buckets().get("Buckets", []):
        try:
            t = _tags(s3.get_bucket_tagging(Bucket=b["Name"])["TagSet"])
        except s3.exceptions.ClientError:
            t = {}
        buckets.append({"id": f"s3:{b['Name']}", "arn": f"arn:aws:s3:::{b['Name']}",
                        "crown_jewel": t.get("CrownJewel", "").lower() == "true", "criticality": int(t.get("Criticality", 3)),
                        "owner": t.get("Owner") or t.get("owner")})
    access = []
    for r in roles:
        for b in buckets:
            allowed = [act for act in S3_READ if any(_allows(d, act, b["arn"]) for d in r["docs"])]
            if allowed:
                access.append({"asset": r["asset"], "role": r["role"], "bucket": b["id"], "actions": allowed})
    return {"assets": assets, "reach": _merge_reach(reach), "buckets": buckets, "access": access, "warnings": warnings}


def _merge_reach(reach: list[dict]) -> list[dict]:
    """One row per zone pair: several security-group rules add up, they don't replace each other."""
    out = {}
    for r in reach:
        m = out.setdefault((r["from"], r["to"]), {"from": r["from"], "to": r["to"], "any": False, "ports": set()})
        m["any"] |= r["any"]
        m["ports"] |= set(r["ports"])
    return [{**r, "ports": sorted(r["ports"])} for r in out.values()]


def _load_balancer_reach(elb, instances: list, sgs: dict) -> list[dict]:
    """Instances behind an internet-facing load balancer are reachable from the internet on the target port.
    shortcut: instance targets of ALB / NLB only; add IP targets and classic ELB when an environment uses them."""
    by_id = {i["InstanceId"]: i for i in instances}
    out = []
    for lb in elb.describe_load_balancers()["LoadBalancers"]:
        if lb.get("Scheme") != "internet-facing":
            continue
        lb_sgs = set(lb.get("SecurityGroups", []))
        open_to_world = not lb_sgs or any(r["CidrIp"].endswith("/0") for g in lb_sgs if g in sgs
                                          for p in sgs[g].get("IpPermissions", []) for r in p.get("IpRanges", []))
        if not open_to_world:
            continue
        for tg in elb.describe_target_groups(LoadBalancerArn=lb["LoadBalancerArn"])["TargetGroups"]:
            for h in elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])["TargetHealthDescriptions"]:
                i, port = by_id.get(h["Target"]["Id"]), h["Target"].get("Port") or tg.get("Port")
                if not i:
                    continue
                for g in i.get("SecurityGroups", []):
                    for perm in sgs[g["GroupId"]].get("IpPermissions", []):
                        any_port, ports = _ports(perm)
                        admits = perm.get("IpRanges") or any(p["GroupId"] in lb_sgs for p in perm.get("UserIdGroupPairs", []))
                        if admits and (any_port or port in ports):
                            out.append({"from": "internet", "to": f"aws:{i['InstanceId']}", "any": False, "ports": [port]})
    return out


def load(region: str | None = None) -> dict:
    d = collect(region)
    db.run("MATCH (f:Zone)-[r:CAN_REACH]->(t:Zone) WHERE t.id STARTS WITH 'aws:' DELETE r")
    db.run("MERGE (:Zone {id: 'internet'}) MERGE (:Zone {id: 'aws:s3'})")
    db.batched("""
        UNWIND $rows AS r MERGE (z:Zone {id: r.zone}) MERGE (a:Asset {id: r.id})
        SET a.ip = r.ip, a.public_ip = r.public_ip, a.instance_id = r.instance_id, a.crown_jewel = r.crown_jewel,
            a.criticality = r.criticality, a.imds_v2 = r.imds_v2, a.cloud = 'aws', a.owner = r.owner, a.os = r.os
        WITH a, z, r OPTIONAL MATCH (a)-[old:IN_ZONE]->() DELETE old
        WITH a, z, r MERGE (a)-[:IN_ZONE]->(z)
        WITH a, r UNWIND r.services AS port
        MERGE (s:Service {id: r.id + ':' + port + '/tcp'}) SET s.port = port, s.protocol = 'tcp'
        MERGE (a)-[:EXPOSES]->(s)""", d["assets"])
    db.batched("""UNWIND $rows AS r MERGE (f:Zone {id: r.from}) WITH f, r MATCH (t:Zone {id: r.to})
                  MERGE (f)-[c:CAN_REACH]->(t) SET c.any = r.any, c.ports = r.ports""", d["reach"])
    db.batched("""UNWIND $rows AS r MERGE (a:Asset {id: r.id})
                  SET a.crown_jewel = r.crown_jewel, a.criticality = r.criticality, a.cloud = 'aws', a.arn = r.arn, a.owner = r.owner
                  WITH a MATCH (z:Zone {id: 'aws:s3'}) MERGE (a)-[:IN_ZONE]->(z)""", d["buckets"])
    db.run("MATCH (:IAMRole)-[x:CAN_ACCESS]->() DELETE x")
    db.batched("""UNWIND $rows AS r MATCH (a:Asset {id: r.asset}), (b:Asset {id: r.bucket})
                  MERGE (role:IAMRole {id: r.role}) MERGE (a)-[:HAS_ROLE]->(role)
                  MERGE (role)-[x:CAN_ACCESS]->(b) SET x.actions = r.actions""", d["access"])
    return {"instances": len(d["assets"]), "reachability": len(d["reach"]), "buckets": len(d["buckets"]),
            "role_access": len(d["access"]), "warnings": d["warnings"]}
