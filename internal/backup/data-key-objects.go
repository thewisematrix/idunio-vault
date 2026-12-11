package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

const (
	dataKeyObjectFormatVersion = 1
	dataKeysFolder             = "data-keys/"
	dataKeyObjectSuffix        = ".json"
	DatabaseReplicaFolder      = "database"
)

type dataKeyObject struct {
	FormatVersion    int    `json:"format_version"`
	KeyID            string `json:"key_id"`
	Tenant           string `json:"tenant"`
	WrappedKeyBase64 string `json:"wrapped_key_base64"`
	MasterKeyID      string `json:"master_key_id"`
	CreatedAt        string `json:"created_at"`
}

type DataKeyObjects struct {
	objects objectstore.ObjectStore
	prefix  string
}

func NewDataKeyObjects(objects objectstore.ObjectStore, prefix string) *DataKeyObjects {
	return &DataKeyObjects{objects: objects, prefix: JoinObjectPath(prefix, dataKeysFolder)}
}

func JoinObjectPath(prefix, name string) string {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" {
		return name
	}
	return prefix + "/" + name
}

func (d *DataKeyObjects) objectName(keyID string) string {
	return d.prefix + keyID + dataKeyObjectSuffix
}

func (d *DataKeyObjects) Put(ctx context.Context, record store.DataKeyRecord) error {
	body, err := json.Marshal(dataKeyObject{
		FormatVersion:    dataKeyObjectFormatVersion,
		KeyID:            record.KeyID,
		Tenant:           record.Tenant,
		WrappedKeyBase64: base64.StdEncoding.EncodeToString(record.WrappedKey),
		MasterKeyID:      record.MasterKeyID,
		CreatedAt:        store.FormatTimestamp(record.CreatedAt),
	})
	if err != nil {
		return fmt.Errorf("encode backup object of data key %q: %w", record.KeyID, err)
	}
	if err := d.objects.Put(ctx, d.objectName(record.KeyID), body); err != nil {
		return fmt.Errorf("write backup object of data key %q: %w", record.KeyID, err)
	}
	return nil
}

func (d *DataKeyObjects) Delete(ctx context.Context, keyID string) error {
	if err := d.objects.Delete(ctx, d.objectName(keyID)); err != nil {
		return fmt.Errorf("delete backup object of data key %q: %w", keyID, err)
	}
	return nil
}

func (d *DataKeyObjects) List(ctx context.Context) ([]store.DataKeyRecord, error) {
	names, err := d.objects.List(ctx, d.prefix)
	if err != nil {
		return nil, fmt.Errorf("list data key backup objects: %w", err)
	}
	var records []store.DataKeyRecord
	for _, name := range names {
		if !strings.HasSuffix(name, dataKeyObjectSuffix) {
			continue
		}
		body, err := d.objects.Get(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("read data key backup object %q: %w", name, err)
		}
		record, err := decodeDataKeyObject(body)
		if err != nil {
			return nil, fmt.Errorf("data key backup object %q: %w", name, err)
		}
		if d.objectName(record.KeyID) != name {
			return nil, fmt.Errorf("data key backup object %q holds key id %q, which does not match its name", name, record.KeyID)
		}
		records = append(records, record)
	}
	return records, nil
}

func decodeDataKeyObject(body []byte) (store.DataKeyRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var object dataKeyObject
	if err := decoder.Decode(&object); err != nil {
		return store.DataKeyRecord{}, fmt.Errorf("is not a valid data key backup object")
	}
	if object.FormatVersion != dataKeyObjectFormatVersion {
		return store.DataKeyRecord{}, fmt.Errorf("has unsupported format_version %d", object.FormatVersion)
	}
	if object.KeyID == "" || object.Tenant == "" || object.MasterKeyID == "" {
		return store.DataKeyRecord{}, fmt.Errorf("is missing key_id, tenant or master_key_id")
	}
	wrappedKey, err := base64.StdEncoding.DecodeString(object.WrappedKeyBase64)
	if err != nil || len(wrappedKey) == 0 {
		return store.DataKeyRecord{}, fmt.Errorf("has an invalid wrapped_key_base64")
	}
	createdAt, err := store.ParseTimestamp(object.CreatedAt)
	if err != nil {
		return store.DataKeyRecord{}, fmt.Errorf("has an invalid created_at")
	}
	return store.DataKeyRecord{
		KeyID:       object.KeyID,
		Tenant:      object.Tenant,
		WrappedKey:  wrappedKey,
		MasterKeyID: object.MasterKeyID,
		CreatedAt:   createdAt,
	}, nil
}
