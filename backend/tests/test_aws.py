from app.importers import aws


def test_policy_allows_wildcards():
    doc = {"Statement": {"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}}
    assert aws._allows(doc, "s3:GetObject", "arn:aws:s3:::data")
    assert not aws._allows(doc, "s3:ListBucket", "arn:aws:s3:::data")
    scoped = {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::data/*"}]}
    assert aws._allows(scoped, "s3:GetObject", "arn:aws:s3:::data")
    assert not aws._allows(scoped, "s3:GetObject", "arn:aws:s3:::other")
    assert not aws._allows({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}, "s3:GetObject", "x")


def test_port_ranges():
    assert aws._ports({"IpProtocol": "-1"}) == (True, [])
    assert aws._ports({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}) == (False, [443])
    assert aws._ports({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}) == (True, [])
