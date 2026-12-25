package backup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/ctlplne/datactl/internal/netx"
)

// Credentials finds what an object store asks for. The source is named by the
// operator; nothing is searched for.
//
//	""             the variables AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN
//	"instance"     the role of the machine at AWS
//	"web-identity" the role that a Kubernetes service account stands for (AWS_ROLE_ARN, AWS_WEB_IDENTITY_TOKEN_FILE)
//	anything else  a file in the format of ~/.aws/credentials, read again when it changes
func Credentials(source, region string, observe netx.Observer) (aws.CredentialsProvider, error) {
	client := func(host string, port int) *http.Client {
		p := netx.NewPolicy(netx.Rule{Host: host, Port: port, Purpose: "credentials for backups"})
		if observe != nil {
			p.Observe(observe)
		}
		return &http.Client{Transport: p.Transport(), Timeout: 20 * time.Second}
	}
	switch source {
	case "":
		id, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
		if id == "" || secret == "" {
			return nil, errors.New("an object store needs credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or name a file, \"instance\" or \"web-identity\" with --s3-credentials")
		}
		c := aws.Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: os.Getenv("AWS_SESSION_TOKEN"), Source: "environment"}
		return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil }), nil
	case "instance":
		return aws.NewCredentialsCache(ec2rolecreds.New(func(o *ec2rolecreds.Options) {
			o.Client = imds.New(imds.Options{HTTPClient: client("169.254.169.254", 80), ClientEnableState: imds.ClientEnabled})
		})), nil
	case "web-identity":
		role, token := os.Getenv("AWS_ROLE_ARN"), os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
		if role == "" || token == "" {
			return nil, errors.New("web-identity needs AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE")
		}
		if region == "" {
			region = "us-east-1"
		}
		c := sts.New(sts.Options{Region: region, HTTPClient: client("sts."+region+".amazonaws.com", 443)})
		return aws.NewCredentialsCache(stscreds.NewWebIdentityRoleProvider(c, role, stscreds.IdentityTokenFile(token), func(o *stscreds.WebIdentityRoleOptions) { o.RoleSessionName = "datactl-backup" })), nil
	}
	if _, err := readCredentials(source); err != nil {
		return nil, err
	}
	return aws.NewCredentialsCache(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		c, err := readCredentials(source)
		c.CanExpire, c.Expires = true, time.Now().Add(5*time.Minute) // somebody may have changed the file
		return c, err
	})), nil
}

// readCredentials reads the first profile of a credentials file.
func readCredentials(path string) (aws.Credentials, error) {
	c := aws.Credentials{Source: "file"}
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return c, fmt.Errorf("credentials for the object store: %w", err)
	}
	defer func() { _ = f.Close() }()
	profiles := 0
	for s := bufio.NewScanner(f); s.Scan(); {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "[") {
			if profiles++; profiles > 1 {
				break
			}
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		switch value = strings.TrimSpace(value); strings.TrimSpace(key) {
		case "aws_access_key_id":
			c.AccessKeyID = value
		case "aws_secret_access_key":
			c.SecretAccessKey = value
		case "aws_session_token":
			c.SessionToken = value
		}
	}
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return c, fmt.Errorf("%s holds no aws_access_key_id and aws_secret_access_key", path)
	}
	return c, nil
}
