package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

const (
	legacyObjectFormatVersion  = 1
	currentObjectFormatVersion = 2
	dataKeysFolder             = "data-keys/"
	dataKeyObjectSuffix        = ".json"
	DatabaseReplicaFolder      = "database"
	parallelObjectReads        = 16
)

type dataKeyObject struct {
	FormatVersion    int    `json:"format_version"`
	KeyID            string `json:"key_id"`
	Tenant           string `json:"tenant"`
	Generation       int64  `json:"generation,omitempty"`
	WrapFormat       int    `json:"wrap_format,omitempty"`
	WrappedKeyBase64 string `json:"wrapped_key_base64"`
	MasterKeyID      string `json:"master_key_id"`
	CreatedAt        string `json:"created_at"`
	Committed        *bool  `json:"committed,omitempty"`
}

type BackedUpDataKey struct {
	Record        store.DataKeyRecord
	Committed     bool
	FormatVersion int
}

func (b BackedUpDataKey) IsLegacy() bool {
	return b.FormatVersion == legacyObjectFormatVersion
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

func (d *DataKeyObjects) Put(ctx context.Context, record store.DataKeyRecord, committed bool) error {
	body, err := json.Marshal(dataKeyObject{
		FormatVersion:    currentObjectFormatVersion,
		KeyID:            record.KeyID,
		Tenant:           record.Tenant,
		Generation:       record.Generation,
		WrapFormat:       record.WrapFormat,
		WrappedKeyBase64: base64.StdEncoding.EncodeToString(record.WrappedKey),
		MasterKeyID:      record.MasterKeyID,
		CreatedAt:        store.FormatTimestamp(record.CreatedAt),
		Committed:        &committed,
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

func (d *DataKeyObjects) List(ctx context.Context) ([]BackedUpDataKey, error) {
	names, err := d.objects.List(ctx, d.prefix)
	if err != nil {
		return nil, fmt.Errorf("list data key backup objects: %w", err)
	}
	var keyObjectNames []string
	for _, name := range names {
		if strings.HasSuffix(name, dataKeyObjectSuffix) {
			keyObjectNames = append(keyObjectNames, name)
		}
	}
	results := make([]BackedUpDataKey, len(keyObjectNames))
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(parallelObjectReads)
	var problemsMutex sync.Mutex
	var problems []error
	for index, name := range keyObjectNames {
		group.Go(func() error {
			body, err := d.objects.Get(groupContext, name)
			if err != nil {
				return fmt.Errorf("read data key backup object %q: %w", name, err)
			}
			backedUp, err := decodeDataKeyObject(body)
			if err == nil && d.objectName(backedUp.Record.KeyID) != name {
				err = fmt.Errorf("holds key id %q, which does not match its name", backedUp.Record.KeyID)
			}
			if err != nil {
				problemsMutex.Lock()
				problems = append(problems, fmt.Errorf("data key backup object %q %w", name, err))
				problemsMutex.Unlock()
				return nil
			}
			results[index] = backedUp
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return results, nil
}

func decodeDataKeyObject(body []byte) (BackedUpDataKey, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var object dataKeyObject
	if err := decoder.Decode(&object); err != nil {
		return BackedUpDataKey{}, errors.New("is not a valid data key backup object")
	}
	if object.KeyID == "" || object.Tenant == "" || object.MasterKeyID == "" {
		return BackedUpDataKey{}, errors.New("is missing key_id, tenant or master_key_id")
	}
	wrappedKey, err := base64.StdEncoding.DecodeString(object.WrappedKeyBase64)
	if err != nil || len(wrappedKey) == 0 {
		return BackedUpDataKey{}, errors.New("has an invalid wrapped_key_base64")
	}
	createdAt, err := store.ParseTimestamp(object.CreatedAt)
	if err != nil {
		return BackedUpDataKey{}, errors.New("has an invalid created_at")
	}
	backedUp := BackedUpDataKey{
		FormatVersion: object.FormatVersion,
		Record: store.DataKeyRecord{
			KeyID:       object.KeyID,
			Tenant:      object.Tenant,
			Generation:  object.Generation,
			WrappedKey:  wrappedKey,
			MasterKeyID: object.MasterKeyID,
			WrapFormat:  object.WrapFormat,
			CreatedAt:   createdAt,
		},
	}
	switch object.FormatVersion {
	case legacyObjectFormatVersion:
		if object.Generation != 0 || object.WrapFormat != 0 || object.Committed != nil {
			return BackedUpDataKey{}, errors.New("has format_version 1 with fields of a later version")
		}
		backedUp.Record.WrapFormat = keywrap.WrapFormatLegacy
		backedUp.Committed = true
	case currentObjectFormatVersion:
		if object.Generation < 1 || object.Committed == nil || (object.WrapFormat != keywrap.WrapFormatLegacy && object.WrapFormat != keywrap.WrapFormatCurrent) {
			return BackedUpDataKey{}, errors.New("is missing generation, wrap_format or committed")
		}
		backedUp.Committed = *object.Committed
	default:
		return BackedUpDataKey{}, fmt.Errorf("has unsupported format_version %d", object.FormatVersion)
	}
	return backedUp, nil
}
