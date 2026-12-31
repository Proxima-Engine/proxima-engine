# DynamoDB native tenant request latency benchmark

Proxima provisions tenant-scoped AWS IAM roles and policies using
`dynamodb:LeadingKeys`. Application requests are sent directly to DynamoDB
using the assumed tenant role; there is no Proxima per-query network proxy.
This tool measures the native tenant-role `GetItem` latency and records proxy
overhead as not applicable.

## Requirements

- Python 3.9 or newer and boto3: `python3 -m pip install boto3`.
- AWS credentials for the intended tenant IAM role (for example, an AWS CLI
  profile that assumes that role).
- A disposable or safe DynamoDB table with an existing item and a correct
  tenant partition key.

## Configure and run

```bash
export AWS_PROFILE=proxima-tenant-a
export AWS_REGION=us-east-1
export PROXIMA_DYNAMODB_BENCH_TABLE=proxima-tenant-acceptance

python3 scripts/benchmark-dynamodb-native-p99.py \
  --key-json '{"tenant_id":{"S":"tenant-a"},"record_id":{"S":"benchmark-item"}}' \
  --clients 5 \
  --iterations-per-client 500 \
  --warmup-per-client 25
```

The key JSON must use DynamoDB AttributeValue format and include the full table
primary key. The script performs only consistent `GetItem` calls. It does not
write or delete records. The report records the AWS caller account and ARN so
you can confirm the intended tenant role was active; it does not include AWS
secret keys.

## Interpretation

This is a tenant-role request-latency baseline, not Proxima proxy overhead.
Confirm the caller ARN is the intended tenant role and run the real AWS
LeadingKeys acceptance test separately. DynamoDB Local does not prove AWS IAM
condition enforcement. Results depend on region, table, capacity mode, item
size, network and SDK retries.
