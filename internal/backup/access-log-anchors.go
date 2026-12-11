package backup

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

const (
	accessLogAnchorsFolder       = "access-log-anchors/"
	accessLogAnchorFormatVersion = 1
	anchorObjectTimeLayout       = "20060102T150405.000000000Z"
)

type accessLogAnchorObject struct {
	FormatVersion   int    `json:"format_version"`
	HeadEntryID     int64  `json:"head_entry_id"`
	HeadEntryMACHex string `json:"head_entry_mac_hex"`
	HeadOccurredAt  string `json:"head_occurred_at"`
	AnchoredAt      string `json:"anchored_at"`
	MACMasterKeyID  string `json:"mac_master_key_id"`
	AnchorMACHex    string `json:"anchor_mac_hex"`
}

type AccessLogAnchors struct {
	objects objectstore.ObjectStore
	prefix  string
}

func NewAccessLogAnchors(objects objectstore.ObjectStore, prefix string) *AccessLogAnchors {
	return &AccessLogAnchors{objects: objects, prefix: JoinObjectPath(prefix, accessLogAnchorsFolder)}
}

func (a *AccessLogAnchors) ObjectName(anchoredAt time.Time) string {
	return a.prefix + anchoredAt.UTC().Format(anchorObjectTimeLayout) + objectSuffix
}

func (a *AccessLogAnchors) Put(ctx context.Context, anchor store.AccessLogAnchor) error {
	body, err := json.Marshal(accessLogAnchorObject{
		FormatVersion:   accessLogAnchorFormatVersion,
		HeadEntryID:     anchor.HeadEntryID,
		HeadEntryMACHex: hex.EncodeToString(anchor.HeadEntryMAC),
		HeadOccurredAt:  store.FormatTimestamp(anchor.HeadOccurredAt),
		AnchoredAt:      store.FormatTimestamp(anchor.AnchoredAt),
		MACMasterKeyID:  anchor.MACMasterKeyID,
		AnchorMACHex:    hex.EncodeToString(anchor.AnchorMAC),
	})
	if err != nil {
		return fmt.Errorf("encode access log anchor: %w", err)
	}
	if err := a.objects.Put(ctx, a.ObjectName(anchor.AnchoredAt), body); err != nil {
		return fmt.Errorf("write access log anchor: %w", err)
	}
	return nil
}

func (a *AccessLogAnchors) Latest(ctx context.Context) (store.AccessLogAnchor, bool, error) {
	names, err := a.objects.List(ctx, a.prefix)
	if err != nil {
		return store.AccessLogAnchor{}, false, fmt.Errorf("list access log anchors: %w", err)
	}
	var anchorNames []string
	for _, name := range names {
		if strings.HasSuffix(name, objectSuffix) {
			anchorNames = append(anchorNames, name)
		}
	}
	if len(anchorNames) == 0 {
		return store.AccessLogAnchor{}, false, nil
	}
	sort.Strings(anchorNames)
	latest := anchorNames[len(anchorNames)-1]
	body, err := a.objects.Get(ctx, latest)
	if err != nil {
		return store.AccessLogAnchor{}, false, fmt.Errorf("read access log anchor %q: %w", latest, err)
	}
	anchor, err := decodeAccessLogAnchor(body)
	if err != nil {
		return store.AccessLogAnchor{}, false, fmt.Errorf("access log anchor %q %w", latest, err)
	}
	if a.ObjectName(anchor.AnchoredAt) != latest {
		return store.AccessLogAnchor{}, false, fmt.Errorf("access log anchor %q holds anchored_at %s, which does not match its name", latest, store.FormatTimestamp(anchor.AnchoredAt))
	}
	return anchor, true, nil
}

func decodeAccessLogAnchor(body []byte) (store.AccessLogAnchor, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var object accessLogAnchorObject
	if err := decoder.Decode(&object); err != nil {
		return store.AccessLogAnchor{}, errors.New("is not a valid access log anchor")
	}
	if object.FormatVersion != accessLogAnchorFormatVersion {
		return store.AccessLogAnchor{}, fmt.Errorf("has unsupported format_version %d", object.FormatVersion)
	}
	headMAC, headErr := hex.DecodeString(object.HeadEntryMACHex)
	anchorMAC, anchorErr := hex.DecodeString(object.AnchorMACHex)
	headOccurredAt, headTimeErr := store.ParseTimestamp(object.HeadOccurredAt)
	anchoredAt, anchoredErr := store.ParseTimestamp(object.AnchoredAt)
	if object.HeadEntryID < 1 || object.MACMasterKeyID == "" || headErr != nil || anchorErr != nil || len(anchorMAC) == 0 || headTimeErr != nil || anchoredErr != nil {
		return store.AccessLogAnchor{}, errors.New("is missing or has invalid fields")
	}
	return store.AccessLogAnchor{
		HeadEntryID:    object.HeadEntryID,
		HeadEntryMAC:   headMAC,
		HeadOccurredAt: headOccurredAt,
		AnchoredAt:     anchoredAt,
		MACMasterKeyID: object.MACMasterKeyID,
		AnchorMAC:      anchorMAC,
	}, nil
}
