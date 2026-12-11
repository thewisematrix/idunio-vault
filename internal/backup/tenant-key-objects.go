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
	tenantKeyObjectFormatVersion = 3
	tenantKeysFolder             = "tenant-keys/"
	dataKeysFolderBeforePurposes = "data-keys/"
	objectSuffix                 = ".json"
	DatabaseReplicaFolder        = "database"
	parallelObjectReads          = 16
)

var ErrDataKeyObjectsWithoutPurpose = errors.New("the backup prefix holds data-keys/ objects written before keys had a purpose (64-byte AES-256-SIV keys); this version keeps only 32-byte index, encryption and quarantine keys and does not convert them; use an empty backup prefix and provision the tenants again")

type tenantKeyObject struct {
	FormatVersion    int    `json:"format_version"`
	KeyID            string `json:"key_id"`
	Tenant           string `json:"tenant"`
	Purpose          string `json:"purpose"`
	Generation       int64  `json:"generation"`
	WrapFormat       int    `json:"wrap_format"`
	WrappedKeyBase64 string `json:"wrapped_key_base64"`
	MasterKeyID      string `json:"master_key_id"`
	CreatedAt        string `json:"created_at"`
	Committed        *bool  `json:"committed"`
}

type BackedUpTenantKey struct {
	Record    store.TenantKeyRecord
	Committed bool
}

type TenantKeyObjects struct {
	objects              objectstore.ObjectStore
	prefix               string
	dataKeysFolderPrefix string
}

func NewTenantKeyObjects(objects objectstore.ObjectStore, prefix string) *TenantKeyObjects {
	return &TenantKeyObjects{
		objects:              objects,
		prefix:               JoinObjectPath(prefix, tenantKeysFolder),
		dataKeysFolderPrefix: JoinObjectPath(prefix, dataKeysFolderBeforePurposes),
	}
}

func JoinObjectPath(prefix, name string) string {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" {
		return name
	}
	return prefix + "/" + name
}

func (d *TenantKeyObjects) objectName(keyID string) string {
	return d.prefix + keyID + objectSuffix
}

func (d *TenantKeyObjects) Put(ctx context.Context, record store.TenantKeyRecord, committed bool) error {
	body, err := json.Marshal(tenantKeyObject{
		FormatVersion:    tenantKeyObjectFormatVersion,
		KeyID:            record.KeyID,
		Tenant:           record.Tenant,
		Purpose:          record.Purpose,
		Generation:       record.Generation,
		WrapFormat:       record.WrapFormat,
		WrappedKeyBase64: base64.StdEncoding.EncodeToString(record.WrappedKey),
		MasterKeyID:      record.MasterKeyID,
		CreatedAt:        store.FormatTimestamp(record.CreatedAt),
		Committed:        &committed,
	})
	if err != nil {
		return fmt.Errorf("encode backup object of tenant key %q: %w", record.KeyID, err)
	}
	if err := d.objects.Put(ctx, d.objectName(record.KeyID), body); err != nil {
		return fmt.Errorf("write backup object of tenant key %q: %w", record.KeyID, err)
	}
	return nil
}

func (d *TenantKeyObjects) Delete(ctx context.Context, keyID string) error {
	if err := d.objects.Delete(ctx, d.objectName(keyID)); err != nil {
		return fmt.Errorf("delete backup object of tenant key %q: %w", keyID, err)
	}
	return nil
}

func (d *TenantKeyObjects) RefuseDataKeyObjectsWithoutPurpose(ctx context.Context) error {
	names, err := d.objects.List(ctx, d.dataKeysFolderPrefix)
	if err != nil {
		return fmt.Errorf("list data key objects written before key purposes: %w", err)
	}
	if len(names) > 0 {
		return fmt.Errorf("%w (%d objects under %s)", ErrDataKeyObjectsWithoutPurpose, len(names), d.dataKeysFolderPrefix)
	}
	return nil
}

func (d *TenantKeyObjects) List(ctx context.Context) ([]BackedUpTenantKey, error) {
	names, err := d.objects.List(ctx, d.prefix)
	if err != nil {
		return nil, fmt.Errorf("list tenant key backup objects: %w", err)
	}
	var keyObjectNames []string
	for _, name := range names {
		if strings.HasSuffix(name, objectSuffix) {
			keyObjectNames = append(keyObjectNames, name)
		}
	}
	results := make([]BackedUpTenantKey, len(keyObjectNames))
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(parallelObjectReads)
	var problemsMutex sync.Mutex
	var problems []error
	for index, name := range keyObjectNames {
		group.Go(func() error {
			body, err := d.objects.Get(groupContext, name)
			if err != nil {
				return fmt.Errorf("read tenant key backup object %q: %w", name, err)
			}
			backedUp, err := decodeTenantKeyObject(body)
			if err == nil && d.objectName(backedUp.Record.KeyID) != name {
				err = fmt.Errorf("holds key id %q, which does not match its name", backedUp.Record.KeyID)
			}
			if err != nil {
				problemsMutex.Lock()
				problems = append(problems, fmt.Errorf("tenant key backup object %q %w", name, err))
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

func decodeTenantKeyObject(body []byte) (BackedUpTenantKey, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var object tenantKeyObject
	if err := decoder.Decode(&object); err != nil {
		return BackedUpTenantKey{}, errors.New("is not a valid tenant key backup object")
	}
	if object.FormatVersion != tenantKeyObjectFormatVersion {
		return BackedUpTenantKey{}, fmt.Errorf("has unsupported format_version %d", object.FormatVersion)
	}
	if object.KeyID == "" || object.Tenant == "" || object.Purpose == "" || object.MasterKeyID == "" {
		return BackedUpTenantKey{}, errors.New("is missing key_id, tenant, purpose or master_key_id")
	}
	if object.Generation < 1 || object.Committed == nil || object.WrapFormat != keywrap.WrapFormatCurrent {
		return BackedUpTenantKey{}, errors.New("is missing generation, wrap_format or committed")
	}
	wrappedKey, err := base64.StdEncoding.DecodeString(object.WrappedKeyBase64)
	if err != nil || len(wrappedKey) == 0 {
		return BackedUpTenantKey{}, errors.New("has an invalid wrapped_key_base64")
	}
	createdAt, err := store.ParseTimestamp(object.CreatedAt)
	if err != nil {
		return BackedUpTenantKey{}, errors.New("has an invalid created_at")
	}
	return BackedUpTenantKey{
		Committed: *object.Committed,
		Record: store.TenantKeyRecord{
			KeyID:       object.KeyID,
			Tenant:      object.Tenant,
			Purpose:     object.Purpose,
			Generation:  object.Generation,
			WrappedKey:  wrappedKey,
			MasterKeyID: object.MasterKeyID,
			WrapFormat:  object.WrapFormat,
			CreatedAt:   createdAt,
		},
	}, nil
}
