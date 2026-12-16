package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/conn-castle/agent-access/protocol"
)

// BlobStore stores opaque E2EE WireFrame blobs exceeding the 20 KiB WebSocket
// inline cap.
type BlobStore interface {
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
}

func sessionBlobKey(requestID string, attempt uint32, direction string, seq uint64) string {
	return fmt.Sprintf("blobs/%s/%d/%s/%d", requestID, attempt, direction, seq)
}

// S3BlobAPI defines the subset of the AWS S3 client used by S3BlobStore.
type S3BlobAPI interface {
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

var _ S3BlobAPI = (*s3.Client)(nil)

// S3BlobStore implements BlobStore backed by an S3 bucket.
type S3BlobStore struct {
	client S3BlobAPI
	bucket string
}

var _ BlobStore = (*S3BlobStore)(nil)

// NewS3BlobStore creates an S3BlobStore targeting bucket.
func NewS3BlobStore(client S3BlobAPI, bucket string) (*S3BlobStore, error) {
	if client == nil {
		return nil, errors.New("s3 client is required")
	}
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return nil, errors.New("s3 bucket name is required")
	}
	return &S3BlobStore{
		client: client,
		bucket: bucket,
	}, nil
}

func (s *S3BlobStore) Put(ctx context.Context, key string, data []byte) error {
	if len(data) > protocol.MaxBlobBytes {
		return fmt.Errorf("blob exceeds %d bytes", protocol.MaxBlobBytes)
	}
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(s.bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String(protocol.ContentTypeProtobuf),
	})
	return err
}

func (s *S3BlobStore) Get(ctx context.Context, key string) ([]byte, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		var noKey *s3types.NoSuchKey
		if errors.As(err, &noKey) {
			return nil, ErrNotFound
		}
		var respErr *smithyhttp.ResponseError
		if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer out.Body.Close()
	data, err := io.ReadAll(io.LimitReader(out.Body, int64(protocol.MaxBlobBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > protocol.MaxBlobBytes {
		return nil, fmt.Errorf("blob exceeds %d bytes", protocol.MaxBlobBytes)
	}
	return data, nil
}

const (
	defaultMaxMemoryBlobs     = 256
	defaultMaxMemoryBlobBytes = 64 * 1024 * 1024
)

// MemoryBlobStore is a bounded in-memory BlobStore for local development and tests.
type MemoryBlobStore struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int
	totalBytes int
	order      []string
	blobs      map[string][]byte
}

var _ BlobStore = (*MemoryBlobStore)(nil)

func NewMemoryBlobStore() *MemoryBlobStore {
	return &MemoryBlobStore{
		maxEntries: defaultMaxMemoryBlobs,
		maxBytes:   defaultMaxMemoryBlobBytes,
		blobs:      make(map[string][]byte),
	}
}

func (m *MemoryBlobStore) Put(_ context.Context, key string, data []byte) error {
	if len(data) > protocol.MaxBlobBytes {
		return fmt.Errorf("blob exceeds %d bytes", protocol.MaxBlobBytes)
	}
	cp := bytes.Clone(data)
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, exists := m.blobs[key]; exists {
		m.totalBytes -= len(old)
	} else {
		m.order = append(m.order, key)
	}
	m.blobs[key] = cp
	m.totalBytes += len(cp)
	for (len(m.blobs) > m.maxEntries || m.totalBytes > m.maxBytes) && len(m.order) > 1 {
		evict := m.order[0]
		m.order = m.order[1:]
		if evict == key {
			continue
		}
		if b, ok := m.blobs[evict]; ok {
			m.totalBytes -= len(b)
			delete(m.blobs, evict)
		}
	}
	return nil
}

func (m *MemoryBlobStore) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[key]
	if !ok {
		return nil, ErrNotFound
	}
	return bytes.Clone(b), nil
}
