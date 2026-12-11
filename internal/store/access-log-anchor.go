package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const accessLogAnchorLabel = "IDUNIO-VAULT-ACCESS-LOG-ANCHOR-V1"

const (
	AnchorStatusHeadPresent        = "anchored_entry_present"
	AnchorStatusHeadExpired        = "anchored_entry_expired_by_retention"
	AnchorStatusNewestEntriesCut   = "newest_entries_missing"
	AnchorStatusHeadMissing        = "anchored_entry_missing"
	AnchorStatusHeadAltered        = "anchored_entry_altered"
	AnchorStatusSignatureInvalid   = "anchor_signature_invalid"
	AnchorStatusSignatureUnchecked = "anchor_signed_by_unconfigured_master_key"
)

type AccessLogAnchor struct {
	HeadEntryID    int64
	HeadEntryMAC   []byte
	HeadOccurredAt time.Time
	AnchoredAt     time.Time
	MACMasterKeyID string
	AnchorMAC      []byte
}

type AnchorCheck struct {
	Status            string
	SignatureChecked  bool
	AnchorHeadEntryID int64
	NewestEntryID     int64
	AnchoredAt        time.Time
}

func (c AnchorCheck) Intact() bool {
	switch c.Status {
	case AnchorStatusHeadPresent, AnchorStatusHeadExpired, AnchorStatusSignatureUnchecked:
		return true
	default:
		return false
	}
}

func anchorMAC(key []byte, anchor AccessLogAnchor) []byte {
	mac := hmac.New(sha256.New, key)
	for _, field := range [][]byte{
		[]byte(accessLogAnchorLabel),
		[]byte(strconv.FormatInt(anchor.HeadEntryID, 10)),
		anchor.HeadEntryMAC,
		[]byte(FormatTimestamp(anchor.HeadOccurredAt)),
		[]byte(FormatTimestamp(anchor.AnchoredAt)),
	} {
		writeMACField(mac, field)
	}
	return mac.Sum(nil)
}

func (s *Store) AccessLogHead(ctx context.Context) (AccessLogRecord, bool, error) {
	records, err := s.readAccessLog(ctx, `SELECT `+accessLogColumns+` FROM access_log ORDER BY entry_id DESC LIMIT 1`)
	if err != nil {
		return AccessLogRecord{}, false, err
	}
	if len(records) == 0 {
		return AccessLogRecord{}, false, nil
	}
	return records[0], true, nil
}

func (s *Store) NewAccessLogAnchor(head AccessLogRecord, anchoredAt time.Time) (AccessLogAnchor, error) {
	masterKeyID := s.keys.CurrentMasterKeyID()
	key, err := s.keys.AccessLogMACKey(masterKeyID)
	if err != nil {
		return AccessLogAnchor{}, fmt.Errorf("access log anchor key: %w", err)
	}
	anchor := AccessLogAnchor{
		HeadEntryID:    head.EntryID,
		HeadEntryMAC:   head.EntryMAC,
		HeadOccurredAt: head.Entry.OccurredAt.UTC(),
		AnchoredAt:     anchoredAt.UTC(),
		MACMasterKeyID: masterKeyID,
	}
	anchor.AnchorMAC = anchorMAC(key, anchor)
	return anchor, nil
}

func (s *Store) CheckAccessLogAgainstAnchor(ctx context.Context, anchor AccessLogAnchor) (AnchorCheck, error) {
	check := AnchorCheck{AnchorHeadEntryID: anchor.HeadEntryID, AnchoredAt: anchor.AnchoredAt}
	key, err := s.keys.AccessLogMACKey(anchor.MACMasterKeyID)
	if err == nil {
		check.SignatureChecked = true
		if !hmac.Equal(anchorMAC(key, anchor), anchor.AnchorMAC) {
			check.Status = AnchorStatusSignatureInvalid
			return check, nil
		}
	}
	var newest, oldest sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(entry_id), MIN(entry_id) FROM access_log`).Scan(&newest, &oldest); err != nil {
		return AnchorCheck{}, fmt.Errorf("read the access log range: %w", err)
	}
	check.NewestEntryID = newest.Int64
	if !newest.Valid || newest.Int64 < anchor.HeadEntryID {
		check.Status = AnchorStatusNewestEntriesCut
		return check, nil
	}
	var entryMAC []byte
	err = s.db.QueryRowContext(ctx, `SELECT entry_mac FROM access_log WHERE entry_id = ?`, anchor.HeadEntryID).Scan(&entryMAC)
	switch {
	case errors.Is(err, sql.ErrNoRows) && oldest.Int64 > anchor.HeadEntryID:
		check.Status = AnchorStatusHeadExpired
	case errors.Is(err, sql.ErrNoRows):
		check.Status = AnchorStatusHeadMissing
	case err != nil:
		return AnchorCheck{}, fmt.Errorf("read the anchored access log entry: %w", err)
	case hmac.Equal(entryMAC, anchor.HeadEntryMAC):
		check.Status = AnchorStatusHeadPresent
	default:
		check.Status = AnchorStatusHeadAltered
	}
	if check.Intact() && !check.SignatureChecked {
		check.Status = AnchorStatusSignatureUnchecked
	}
	return check, nil
}
