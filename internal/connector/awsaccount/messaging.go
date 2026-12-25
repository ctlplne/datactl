package awsaccount

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	"github.com/aws/aws-sdk-go-v2/service/kafka"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

func listSQS(ctx context.Context, l *lister) error {
	c := sqs.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *sqs.Options) { o.BaseEndpoint = host("sqs", l.region) })
	var urls []string
	err := pages(ctx, func(token *string) (*string, error) {
		// Without MaxResults the answer stops at 1000 and has no next token.
		r, err := c.ListQueues(ctx, &sqs.ListQueuesInput{NextToken: token, MaxResults: aws.Int32(1000)})
		if err != nil {
			return nil, err
		}
		if urls = append(urls, r.QueueUrls...); len(urls) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("sqs:ListQueues", err)
	}
	slices.Sort(urls)
	for _, u := range limit(ctx, urls) {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := u[strings.LastIndexByte(u, '/')+1:]
		st := cloudstore.Store{ID: l.arn("sqs", name), Type: "sqs_queue", Category: "queue", Name: name, Public: cloudstore.No}
		// The address of the queue is put together here. The URL of the answer
		// is only a parameter; the request still goes to the regional host.
		r, err := c.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{QueueUrl: &u, AttributeNames: []sqstypes.QueueAttributeName{
			"Policy", "KmsMasterKeyId", "SqsManagedSseEnabled", "QueueArn"}})
		if hasCode(err, "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist") {
			continue
		}
		policy := ""
		if err != nil {
			st.Miss(reason(l.s.failed("sqs:GetQueueAttributes", err)))
			st.Public = cloudstore.Unknown
		} else {
			st.Key = r.Attributes["KmsMasterKeyId"]
			st.Encrypted = yesNo(st.Key != "" || r.Attributes["SqsManagedSseEnabled"] == "true")
			policy = r.Attributes["Policy"]
			resourcePolicy(&st, policy)
		}
		if err := l.store(ctx, st, policy); err != nil {
			return err
		}
	}
	return nil
}

func listSNS(ctx context.Context, l *lister) error {
	c := sns.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *sns.Options) { o.BaseEndpoint = host("sns", l.region) })
	var arns []string
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListTopics(ctx, &sns.ListTopicsInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, t := range r.Topics {
			arns = append(arns, aws.ToString(t.TopicArn))
		}
		if len(arns) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("sns:ListTopics", err)
	}
	slices.Sort(arns)
	for _, arn := range limit(ctx, arns) {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := cloudstore.Store{ID: arn, Type: "sns_topic", Category: "stream", Name: arn[strings.LastIndexByte(arn, ':')+1:], Public: cloudstore.No}
		r, err := c.GetTopicAttributes(ctx, &sns.GetTopicAttributesInput{TopicArn: &arn})
		if hasCode(err, "NotFound", "NotFoundException") {
			continue
		}
		policy := ""
		if err != nil {
			st.Miss(reason(l.s.failed("sns:GetTopicAttributes", err)))
			st.Public = cloudstore.Unknown
		} else {
			if st.Key = r.Attributes["KmsMasterKeyId"]; st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			policy = r.Attributes["Policy"]
			resourcePolicy(&st, policy)
		}
		if err := l.store(ctx, st, policy); err != nil {
			return err
		}
	}
	return nil
}

func listKinesis(ctx context.Context, l *lister) error {
	c := kinesis.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *kinesis.Options) { o.BaseEndpoint = host("kinesis", l.region) })
	var names []string
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListStreams(ctx, &kinesis.ListStreamsInput{NextToken: token, Limit: aws.Int32(100)})
		if err != nil {
			return nil, err
		}
		if names = append(names, r.StreamNames...); len(names) > cloudstore.MaxStores {
			return nil, cloudstore.ErrTooMany
		}
		if !aws.ToBool(r.HasMoreStreams) {
			return nil, nil
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("kinesis:ListStreams", err)
	}
	slices.Sort(names)
	for _, name := range limit(ctx, names) {
		if err := ctx.Err(); err != nil {
			return err
		}
		st := cloudstore.Store{ID: l.arn("kinesis", "stream/"+name), Type: "kinesis_stream", Category: "stream", Name: name, Public: cloudstore.No}
		r, err := c.DescribeStreamSummary(ctx, &kinesis.DescribeStreamSummaryInput{StreamName: &name})
		if hasCode(err, "ResourceNotFoundException") {
			continue
		}
		policy := ""
		if err != nil {
			st.Miss(reason(l.s.failed("kinesis:DescribeStreamSummary", err)))
			st.Public = cloudstore.Unknown
		} else if d := r.StreamDescriptionSummary; d != nil {
			st.ID, st.Created = aws.ToString(d.StreamARN), aws.ToTime(d.StreamCreationTimestamp)
			st.Encrypted, st.Key = yesNo(d.EncryptionType == "KMS"), aws.ToString(d.KeyId)
			p, err := c.GetResourcePolicy(ctx, &kinesis.GetResourcePolicyInput{ResourceARN: &st.ID})
			switch {
			case hasCode(err, "ResourceNotFoundException"):
			case err != nil:
				st.Miss(reason(l.s.failed("kinesis:GetResourcePolicy", err)))
				st.Doubt("the resource policy could not be read")
			default:
				policy = aws.ToString(p.Policy)
				resourcePolicy(&st, policy)
			}
		}
		if err := l.store(ctx, st, policy); err != nil {
			return err
		}
	}
	return nil
}

func listMSK(ctx context.Context, l *lister) error {
	c := kafka.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *kafka.Options) { o.BaseEndpoint = host("kafka", l.region) })
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListClustersV2(ctx, &kafka.ListClustersV2Input{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("kafka:ListClustersV2", err)
		}
		for _, x := range limit(ctx, r.ClusterInfoList) {
			arn := aws.ToString(x.ClusterArn)
			st := cloudstore.Store{ID: arn, Type: "msk_cluster", Category: "stream", Name: aws.ToString(x.ClusterName), Engine: "kafka",
				Created: aws.ToTime(x.CreationTime), Tags: x.Tags}
			if p := x.Provisioned; p != nil {
				if e := p.EncryptionInfo; e != nil && e.EncryptionAtRest != nil {
					if st.Key = aws.ToString(e.EncryptionAtRest.DataVolumeKMSKeyId); st.Key != "" {
						st.Encrypted = cloudstore.Yes
					}
				}
				if p.CurrentBrokerSoftwareInfo != nil {
					st.Version = aws.ToString(p.CurrentBrokerSoftwareInfo.KafkaVersion)
				}
				public := false
				var groups []string
				if n := p.BrokerNodeGroupInfo; n != nil {
					groups = n.SecurityGroups
					if ci := n.ConnectivityInfo; ci != nil && ci.PublicAccess != nil {
						t := aws.ToString(ci.PublicAccess.Type)
						public = t != "" && t != "DISABLED"
					}
				}
				l.network(ctx, &st, groups, 0, &public)
			}
			policy := ""
			p, err := c.GetClusterPolicy(ctx, &kafka.GetClusterPolicyInput{ClusterArn: &arn})
			switch {
			case hasCode(err, "NotFoundException"):
			case err != nil:
				st.Miss(reason(l.s.failed("kafka:GetClusterPolicy", err)))
			default:
				// The policy opens the cluster to private connections of other
				// accounts, not to the internet.
				policy = aws.ToString(p.Policy)
				private := st.Public
				resourcePolicy(&st, policy)
				st.Public = private
			}
			if err := l.store(ctx, st, policy); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
	return err
}

// listSecrets reads names and settings only. The value of a secret is never
// asked for.
func listSecrets(ctx context.Context, l *lister) error {
	c := secretsmanager.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *secretsmanager.Options) { o.BaseEndpoint = host("secretsmanager", l.region) })
	return pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListSecrets(ctx, &secretsmanager.ListSecretsInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("secretsmanager:ListSecrets", err)
		}
		for _, x := range limit(ctx, r.SecretList) {
			arn := aws.ToString(x.ARN)
			// The description of a secret is free text in which people write
			// values. It is not kept.
			st := cloudstore.Store{ID: arn, Type: "secret", Category: "secret", Name: aws.ToString(x.Name), Encrypted: cloudstore.Yes,
				Key: aws.ToString(x.KmsKeyId), Created: aws.ToTime(x.CreatedDate), Public: cloudstore.No, Tags: map[string]string{}}
			if x.LastAccessedDate != nil {
				st.LastUsed = x.LastAccessedDate.UTC().Truncate(24 * time.Hour)
			}
			for _, t := range x.Tags {
				st.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
			}
			policy := ""
			p, err := c.GetResourcePolicy(ctx, &secretsmanager.GetResourcePolicyInput{SecretId: &arn})
			switch {
			case hasCode(err, "ResourceNotFoundException"):
			case err != nil:
				st.Miss(reason(l.s.failed("secretsmanager:GetResourcePolicy", err)))
				st.Doubt("the resource policy could not be read")
			default:
				policy = aws.ToString(p.ResourcePolicy)
				resourcePolicy(&st, policy)
			}
			if err := l.store(ctx, st, policy); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
}

func listKnowledgeBases(ctx context.Context, l *lister) error {
	c := bedrockagent.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *bedrockagent.Options) { o.BaseEndpoint = host("bedrock-agent", l.region) })
	return pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListKnowledgeBases(ctx, &bedrockagent.ListKnowledgeBasesInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("bedrock:ListKnowledgeBases", err)
		}
		for _, x := range limit(ctx, r.KnowledgeBaseSummaries) {
			id := aws.ToString(x.KnowledgeBaseId)
			st := cloudstore.Store{ID: l.arn("bedrock", "knowledge-base/"+id), Type: "bedrock_knowledge_base", Category: "ai", Name: aws.ToString(x.Name),
				Public: cloudstore.No, Extra: map[string]string{}}
			var from []string
			var sources *string
			for range 20 {
				ds, err := c.ListDataSources(ctx, &bedrockagent.ListDataSourcesInput{KnowledgeBaseId: &id, NextToken: sources, MaxResults: aws.Int32(100)})
				if err != nil {
					st.Miss(reason(l.s.failed("bedrock:ListDataSources", err)))
					break
				}
				for _, d := range ds.DataSourceSummaries {
					g, err := c.GetDataSource(ctx, &bedrockagent.GetDataSourceInput{KnowledgeBaseId: &id, DataSourceId: d.DataSourceId})
					if err != nil {
						st.Miss(reason(l.s.failed("bedrock:GetDataSource", err)))
						continue
					}
					cfg := g.DataSource.DataSourceConfiguration
					if cfg != nil && cfg.S3Configuration != nil {
						from = append(from, aws.ToString(cfg.S3Configuration.BucketArn))
					} else if cfg != nil {
						from = append(from, "a data source of type "+string(cfg.Type)+" whose location is not read")
					}
				}
				if sources = ds.NextToken; aws.ToString(sources) == "" {
					break
				}
			}
			slices.Sort(from)
			st.Extra["reads_from"] = strings.Join(slices.Compact(from), " ")
			if err := l.store(ctx, st); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
}

func listNotebooks(ctx context.Context, l *lister) error {
	c := sagemaker.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *sagemaker.Options) { o.BaseEndpoint = host("sagemaker", l.region) })
	return pages(ctx, func(token *string) (*string, error) {
		r, err := c.ListNotebookInstances(ctx, &sagemaker.ListNotebookInstancesInput{NextToken: token, MaxResults: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("sagemaker:ListNotebookInstances", err)
		}
		for _, x := range limit(ctx, r.NotebookInstances) {
			name := aws.ToString(x.NotebookInstanceName)
			// A notebook is opened through IAM; its direct internet access is
			// outbound only.
			st := cloudstore.Store{ID: aws.ToString(x.NotebookInstanceArn), Type: "sagemaker_notebook", Category: "ai", Name: name,
				Created: aws.ToTime(x.CreationTime), Public: cloudstore.No, Extra: map[string]string{}}
			d, err := c.DescribeNotebookInstance(ctx, &sagemaker.DescribeNotebookInstanceInput{NotebookInstanceName: &name})
			if err != nil {
				st.Miss(reason(l.s.failed("sagemaker:DescribeNotebookInstance", err)))
			} else {
				if st.Key = aws.ToString(d.KmsKeyId); st.Key != "" {
					st.Encrypted = cloudstore.Yes
				}
				st.Size = int64(aws.ToInt32(d.VolumeSizeInGB)) << 30
				st.Extra["direct_internet_access"] = string(d.DirectInternetAccess)
			}
			if err := l.store(ctx, st); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
}
