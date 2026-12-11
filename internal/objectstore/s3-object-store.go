package objectstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const defaultS3CompatibleRegion = "us-east-1"

type S3Options struct {
	Bucket   string
	Region   string
	Endpoint string
}

type S3ObjectStore struct {
	client *s3.Client
	bucket string
}

func NewS3ObjectStore(ctx context.Context, options S3Options) (*S3ObjectStore, error) {
	var loadOptions []func(*awsconfig.LoadOptions) error
	region := options.Region
	if region == "" && options.Endpoint != "" {
		region = defaultS3CompatibleRegion
	}
	if region != "" {
		loadOptions = append(loadOptions, awsconfig.WithRegion(region))
	}
	awsConfig, err := awsconfig.LoadDefaultConfig(ctx, loadOptions...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	if awsConfig.Region == "" {
		bucketRegion, err := findBucketRegion(ctx, awsConfig, options.Bucket)
		if err != nil {
			return nil, err
		}
		awsConfig.Region = bucketRegion
	}
	client := s3.NewFromConfig(awsConfig, func(o *s3.Options) {
		if options.Endpoint == "" {
			return
		}
		endpoint := options.Endpoint
		if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
			endpoint = "https://" + endpoint
		}
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return &S3ObjectStore{client: client, bucket: options.Bucket}, nil
}

func findBucketRegion(ctx context.Context, awsConfig aws.Config, bucket string) (string, error) {
	lookupConfig := awsConfig.Copy()
	lookupConfig.Region = defaultS3CompatibleRegion
	output, err := s3.NewFromConfig(lookupConfig).GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(bucket)})
	if err != nil {
		return "", fmt.Errorf("find region of s3 bucket %q (set VAULT_BACKUP_REGION to skip this lookup): %w", bucket, err)
	}
	if output.LocationConstraint == "" {
		return defaultS3CompatibleRegion, nil
	}
	return string(output.LocationConstraint), nil
}

func (s *S3ObjectStore) Put(ctx context.Context, name string, body []byte) error {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(name),
		Body:          bytes.NewReader(body),
		ContentLength: aws.Int64(int64(len(body))),
		ContentType:   aws.String("application/json"),
	})
	if err != nil {
		return fmt.Errorf("put s3 object %q: %w", name, err)
	}
	return nil
}

func (s *S3ObjectStore) Get(ctx context.Context, name string) ([]byte, error) {
	output, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(name)})
	if err != nil {
		var noSuchKey *types.NoSuchKey
		if errors.As(err, &noSuchKey) {
			return nil, ErrObjectNotFound
		}
		return nil, fmt.Errorf("get s3 object %q: %w", name, err)
	}
	defer output.Body.Close()
	body, err := io.ReadAll(output.Body)
	if err != nil {
		return nil, fmt.Errorf("read s3 object %q: %w", name, err)
	}
	return body, nil
}

func (s *S3ObjectStore) List(ctx context.Context, prefix string) ([]string, error) {
	paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{Bucket: aws.String(s.bucket), Prefix: aws.String(prefix)})
	var names []string
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list s3 objects under %q: %w", prefix, err)
		}
		for _, object := range page.Contents {
			names = append(names, aws.ToString(object.Key))
		}
	}
	return names, nil
}

func (s *S3ObjectStore) Delete(ctx context.Context, name string) error {
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(name)}); err != nil {
		return fmt.Errorf("delete s3 object %q: %w", name, err)
	}
	return nil
}
