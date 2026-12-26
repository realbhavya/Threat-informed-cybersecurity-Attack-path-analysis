"""Seed the Moto AWS emulator with a small, realistically misconfigured environment.

  internet --443--> aws-web (IMDSv1, role web-role) --8080--> aws-worker
  web-role has s3:GetObject on "*"  ->  s3:customer-data (CrownJewel=true)

Run inside the api container (AWS_ENDPOINT_URL points at moto):
  docker compose exec api python /demo/aws_seed.py
Refuses to run without AWS_ENDPOINT_URL so it never touches a real account.
"""
import json
import os
import sys

import boto3

if not os.getenv("AWS_ENDPOINT_URL"):
    sys.exit("AWS_ENDPOINT_URL is not set: refusing to seed a real AWS account")

REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
ec2, iam, s3 = (boto3.client(s, region_name=REGION) for s in ("ec2", "iam", "s3"))

vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.1.0/24")["Subnet"]["SubnetId"]
ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})  # the web host is internet-facing
web_sg = ec2.create_security_group(GroupName="web", Description="public web", VpcId=vpc)["GroupId"]
worker_sg = ec2.create_security_group(GroupName="worker", Description="internal", VpcId=vpc)["GroupId"]
ec2.authorize_security_group_ingress(GroupId=web_sg, IpPermissions=[
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
ec2.authorize_security_group_ingress(GroupId=worker_sg, IpPermissions=[
    {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "UserIdGroupPairs": [{"GroupId": web_sg}]}])

trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=json.dumps(trust))
iam.put_role_policy(RoleName="web-role", PolicyName="too-broad", PolicyDocument=json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))
iam.create_instance_profile(InstanceProfileName="web-profile")
iam.add_role_to_instance_profile(InstanceProfileName="web-profile", RoleName="web-role")

s3.create_bucket(Bucket="customer-data")
s3.put_bucket_tagging(Bucket="customer-data", Tagging={"TagSet": [
    {"Key": "CrownJewel", "Value": "true"}, {"Key": "Criticality", "Value": "5"}, {"Key": "Owner", "Value": "data-platform"}]})

# A Linux AMI: the demo hosts are Linux, and detection coverage depends on the OS.
ami = next(i["ImageId"] for i in ec2.describe_images()["Images"] if i.get("Platform") != "windows")


def launch(name, sg, ip, owner="cloud-team", **kw):
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SubnetId=subnet,
                      SecurityGroupIds=[sg], PrivateIpAddress=ip,
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}, {"Key": "Owner", "Value": owner}]}], **kw)


launch("aws-web", web_sg, "10.10.1.10", IamInstanceProfile={"Name": "web-profile"},
       MetadataOptions={"HttpTokens": "optional"})
launch("aws-worker", worker_sg, "10.10.1.20", MetadataOptions={"HttpTokens": "required"})
print("seeded: aws-web (public, IMDSv1, web-role), aws-worker, s3://customer-data")
