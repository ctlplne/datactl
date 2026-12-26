module github.com/ctlplne/datactl

go 1.26.10

toolchain go1.27.5

require (
	github.com/aws/aws-sdk-go-v2 v1.51.2
	github.com/aws/aws-sdk-go-v2/credentials v1.22.3
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.17
	github.com/aws/aws-sdk-go-v2/service/backup v1.74.3
	github.com/aws/aws-sdk-go-v2/service/bedrockagent v1.73.3
	github.com/aws/aws-sdk-go-v2/service/dynamodb v1.76.3
	github.com/aws/aws-sdk-go-v2/service/dynamodbstreams v1.50.3
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.358.0
	github.com/aws/aws-sdk-go-v2/service/efs v1.55.3
	github.com/aws/aws-sdk-go-v2/service/elasticache v1.68.3
	github.com/aws/aws-sdk-go-v2/service/fsx v1.78.3
	github.com/aws/aws-sdk-go-v2/service/iam v1.72.3
	github.com/aws/aws-sdk-go-v2/service/kafka v1.68.3
	github.com/aws/aws-sdk-go-v2/service/kinesis v1.60.3
	github.com/aws/aws-sdk-go-v2/service/memorydb v1.45.3
	github.com/aws/aws-sdk-go-v2/service/opensearch v1.92.3
	github.com/aws/aws-sdk-go-v2/service/opensearchserverless v1.43.3
	github.com/aws/aws-sdk-go-v2/service/organizations v1.66.3
	github.com/aws/aws-sdk-go-v2/service/rds v1.139.2
	github.com/aws/aws-sdk-go-v2/service/redshift v1.75.3
	github.com/aws/aws-sdk-go-v2/service/redshiftdata v1.54.3
	github.com/aws/aws-sdk-go-v2/service/redshiftserverless v1.50.3
	github.com/aws/aws-sdk-go-v2/service/s3 v1.119.3
	github.com/aws/aws-sdk-go-v2/service/s3control v1.84.3
	github.com/aws/aws-sdk-go-v2/service/sagemaker v1.302.0
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.53.3
	github.com/aws/aws-sdk-go-v2/service/sns v1.50.3
	github.com/aws/aws-sdk-go-v2/service/sqs v1.55.3
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.3
	github.com/aws/smithy-go v1.32.0
	github.com/ctlplne/datactl/sdk/go v0.0.0
	github.com/danielgtaylor/huma/v2 v2.41.0
	github.com/go-asn1-ber/asn1-ber v1.5.8
	github.com/go-ldap/ldap/v3 v3.4.15
	github.com/go-sql-driver/mysql v1.9.3
	github.com/google/rpmpack v0.7.1
	github.com/jackc/pgx/v5 v5.14.0
	github.com/modelcontextprotocol/go-sdk v1.9.1
	github.com/twmb/franz-go v1.22.2
	github.com/twmb/franz-go/pkg/kfake v0.0.0-20260515175617-8268a5d078c0
	github.com/twmb/franz-go/pkg/kmsg v1.15.0
	go.mongodb.org/mongo-driver/v2 v2.11.0
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/crypto v0.62.0
	golang.org/x/crypto/x509roots/fallback v0.0.0-20261222204925-9fdfd382df7f
	golang.org/x/sys v0.51.0
)

require (
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.8.2 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.32 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.21 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.21.2 // indirect
	github.com/bodgit/sevenzip v1.6.5
	github.com/google/jsonschema-go v0.4.3 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/klauspost/compress v1.21.0
	github.com/parquet-go/parquet-go v0.34.1
	github.com/segmentio/asm v1.1.3 // indirect
	github.com/segmentio/encoding v0.5.4 // indirect
	github.com/ulikunitz/xz v0.5.18
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/net v0.65.0
	golang.org/x/oauth2 v0.35.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0
	golang.org/x/time v0.16.0 // indirect
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery v1.13.20 // indirect
	github.com/bodgit/plumbing v1.3.0 // indirect
	github.com/bodgit/windows v1.0.1 // indirect
	github.com/cavaliergopher/cpio v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hashicorp/golang-lru/v2 v2.0.7 // indirect
	github.com/klauspost/pgzip v1.2.6 // indirect
	github.com/parquet-go/bitpack v1.1.1 // indirect
	github.com/parquet-go/jsonlite v1.5.7 // indirect
	github.com/pierrec/lz4/v4 v4.1.35 // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/stangelandcl/ppmd v0.1.1 // indirect
	github.com/twpayne/go-geom v1.6.1 // indirect
	github.com/xdg-go/scram v1.4.0 // indirect
	github.com/xdg-go/stringprep v1.0.4 // indirect
	github.com/youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78 // indirect
	go4.org v0.0.0-20260112195520-a5071408f32f // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/ctlplne/datactl/sdk/go => ./sdk/go
