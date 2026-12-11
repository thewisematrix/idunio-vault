package objectstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

var ErrS3RegionMissing = errors.New("the S3 region is not set: set VAULT_BACKUP_REGION or AWS_REGION")

type S3Options struct {
	Bucket              string
	Region              string
	Endpoint            string
	ExpectedBucketOwner string
}

type S3ObjectStore struct {
	client              *s3.Client
	bucket              string
	region              string
	expectedBucketOwner *string
}

func NewS3ObjectStore(ctx context.Context, options S3Options) (*S3ObjectStore, error) {
	var loadOptions []func(*awsconfig.LoadOptions) error
	if options.Region != "" {
		loadOptions = append(loadOptions, awsconfig.WithRegion(options.Region))
	}
	awsConfig, err := awsconfig.LoadDefaultConfig(ctx, loadOptions...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	if awsConfig.Region == "" {
		return nil, ErrS3RegionMissing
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
	store := &S3ObjectStore{client: client, bucket: options.Bucket, region: awsConfig.Region}
	if options.ExpectedBucketOwner != "" {
		store.expectedBucketOwner = aws.String(options.ExpectedBucketOwner)
	}
	return store, nil
}

func (s *S3ObjectStore) Region() string {
	return s.region
}

func (s *S3ObjectStore) put(ctx context.Context, name string, body []byte, ifNoneMatch, ifMatch *string) (string, error) {
	output, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:              aws.String(s.bucket),
		Key:                 aws.String(name),
		Body:                bytes.NewReader(body),
		ContentLength:       aws.Int64(int64(len(body))),
		ContentType:         aws.String("application/json"),
		ExpectedBucketOwner: s.expectedBucketOwner,
		IfNoneMatch:         ifNoneMatch,
		IfMatch:             ifMatch,
	})
	if err != nil {
		if isPreconditionFailed(err) {
			return "", ErrPreconditionFailed
		}
		return "", fmt.Errorf("put s3 object %q: %w", name, err)
	}
	return aws.ToString(output.ETag), nil
}

func (s *S3ObjectStore) Put(ctx context.Context, name string, body []byte) error {
	_, err := s.put(ctx, name, body, nil, nil)
	return err
}

func (s *S3ObjectStore) PutIfAbsent(ctx context.Context, name string, body []byte) (string, error) {
	return s.put(ctx, name, body, aws.String("*"), nil)
}

func (s *S3ObjectStore) PutIfVersion(ctx context.Context, name string, body []byte, version string) (string, error) {
	return s.put(ctx, name, body, nil, aws.String(version))
}

func (s *S3ObjectStore) Get(ctx context.Context, name string) ([]byte, error) {
	body, _, err := s.GetVersioned(ctx, name)
	return body, err
}

func (s *S3ObjectStore) GetVersioned(ctx context.Context, name string) ([]byte, string, error) {
	output, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(name), ExpectedBucketOwner: s.expectedBucketOwner})
	if err != nil {
		if isNotFound(err) {
			return nil, "", ErrObjectNotFound
		}
		return nil, "", fmt.Errorf("get s3 object %q: %w", name, err)
	}
	defer output.Body.Close()
	body, err := readLimited(output.Body, name)
	if err != nil {
		return nil, "", err
	}
	return body, aws.ToString(output.ETag), nil
}

func (s *S3ObjectStore) List(ctx context.Context, prefix string) ([]string, error) {
	paginator := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{Bucket: aws.String(s.bucket), Prefix: aws.String(prefix), ExpectedBucketOwner: s.expectedBucketOwner})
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
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(name), ExpectedBucketOwner: s.expectedBucketOwner}); err != nil {
		return fmt.Errorf("delete s3 object %q: %w", name, err)
	}
	return nil
}

func (s *S3ObjectStore) DeleteIfVersion(ctx context.Context, name string, version string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(name), IfMatch: aws.String(version), ExpectedBucketOwner: s.expectedBucketOwner})
	if err != nil {
		if isPreconditionFailed(err) {
			return ErrPreconditionFailed
		}
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("delete s3 object %q: %w", name, err)
	}
	return nil
}

func httpStatus(err error) int {
	var responseError *smithyhttp.ResponseError
	if errors.As(err, &responseError) {
		return responseError.HTTPStatusCode()
	}
	return 0
}

func isPreconditionFailed(err error) bool {
	var apiError smithy.APIError
	if errors.As(err, &apiError) {
		switch apiError.ErrorCode() {
		case "PreconditionFailed", "ConditionalRequestConflict":
			return true
		}
	}
	status := httpStatus(err)
	return status == http.StatusPreconditionFailed || status == http.StatusConflict
}

func isNotFound(err error) bool {
	var noSuchKey *types.NoSuchKey
	if errors.As(err, &noSuchKey) {
		return true
	}
	var apiError smithy.APIError
	if errors.As(err, &apiError) && (apiError.ErrorCode() == "NoSuchKey" || apiError.ErrorCode() == "NotFound") {
		return true
	}
	return httpStatus(err) == http.StatusNotFound
}
