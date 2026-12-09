"""랩용 가짜 AWS 계정(moto 서버)에 리소스를 만든다. ⚠️ 랩 전용 (deploy/lab, D-048).

worker 컨테이너 안에서 실행한다 (AWS_ENDPOINT_URL=http://moto:5000 이 설정되어 있어야 한다):
    docker compose -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml exec worker python scripts/lab_seed_aws.py

만드는 것 (moto 기본 계정 123456789012, us-east-1):
- EC2 인스턴스 lab-redis + EIP 172.30.0.12 (랩의 실제 redis 컨테이너 IP)
- SG lab-redis-sg: 6379, 22를 0.0.0.0/0에 개방 → 스캔 후 6379는 "확인된 노출", 22는 "잠재 노출"
- Route53 lab.example.internal A 172.30.0.12, 퍼블릭 정책 S3 버킷 (Prowler 점검 대상)
여러 번 실행해도 같은 상태가 된다.
"""

import json
import os
import sys

import boto3

REGION = "us-east-1"
LAB_IP = "172.30.0.12"


def main() -> int:
    endpoint = os.environ.get("AWS_ENDPOINT_URL", "")
    if not endpoint.startswith("http://moto"):
        print("AWS_ENDPOINT_URL이 랩 moto 서버가 아닙니다. 실제 AWS에 리소스를 만들지 않도록 중단합니다.", file=sys.stderr)
        return 2
    s = boto3.Session(region_name=REGION)
    ec2 = s.client("ec2")
    if ec2.describe_addresses(Filters=[{"Name": "public-ip", "Values": [LAB_IP]}])["Addresses"]:
        print("이미 시드되어 있습니다.")
        return 0
    sg = ec2.create_security_group(GroupName="lab-redis-sg", Description="lab: intentionally world-open")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]} for p in (6379, 22)
    ])  # fmt: skip
    vpc = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"][0]["SubnetId"]
    # 자동 공인 IP를 끈 서브넷에 띄운다: moto가 임의로 주는 공인 IP(실제 인터넷 주소일 수 있음)가 자산으로 잡히지 않게
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": False})
    tags = [{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "lab-redis"}, {"Key": "env", "Value": "lab"}]}]
    run = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, SubnetId=subnet, SecurityGroupIds=[sg], TagSpecifications=tags)
    iid = run["Instances"][0]["InstanceId"]
    alloc = ec2.allocate_address(Domain="vpc", Address=LAB_IP)["AllocationId"]
    ec2.associate_address(AllocationId=alloc, InstanceId=iid)
    ec2.create_tags(Resources=[alloc], Tags=[{"Key": "Name", "Value": "lab-redis-eip"}])

    zone = s.client("route53").create_hosted_zone(Name="lab.example.internal", CallerReference="asm-lab")["HostedZone"]["Id"]
    record = {"Name": "redis.lab.example.internal", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": LAB_IP}]}
    change = {"Changes": [{"Action": "CREATE", "ResourceRecordSet": record}]}
    s.client("route53").change_resource_record_sets(HostedZoneId=zone, ChangeBatch=change)

    s3 = s.client("s3")
    s3.create_bucket(Bucket="asm-lab-public")
    s3.put_bucket_policy(Bucket="asm-lab-public", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::asm-lab-public/*"}]}))  # fmt: skip

    ips = [i.get("PublicIpAddress") for r in ec2.describe_instances()["Reservations"] for i in r["Instances"]]
    print(f"시드 완료: instance {iid}, EIP {LAB_IP}, SG {sg}, 인스턴스 공인 IP {ips}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
