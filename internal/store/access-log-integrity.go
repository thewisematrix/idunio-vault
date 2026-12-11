package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
)

type AccessLogVerification struct {
	CheckedEntryCount        int
	UnsignedEntryCount       int
	UnverifiableEntryCount   int
	UnverifiableMasterKeyIDs []string
	MismatchedEntryIDs       []int64
}

func (v AccessLogVerification) Intact() bool {
	return len(v.MismatchedEntryIDs) == 0
}

func accessLogEntryMAC(key, previousMAC []byte, entry AccessLogEntry) []byte {
	mac := hmac.New(sha256.New, key)
	writeMACField(mac, previousMAC)
	for _, field := range []string{
		FormatTimestamp(entry.OccurredAt),
		entry.ClientKeyID,
		entry.Action,
		entry.Tenant,
		entry.KeyID,
		entry.Outcome,
		entry.RemoteAddr,
		entry.RequestID,
	} {
		writeMACField(mac, []byte(field))
	}
	return mac.Sum(nil)
}

func writeMACField(mac hash.Hash, field []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(field)))
	mac.Write(length[:])
	mac.Write(field)
}

func (s *Store) VerifyAccessLog(ctx context.Context, newestEntryLimit int) (AccessLogVerification, error) {
	limit := newestEntryLimit
	if limit <= 0 {
		limit = -1
	}
	records, err := s.readAccessLog(ctx, `SELECT entry_id, occurred_at, client_key_id, action, tenant, key_id, outcome, remote_addr, request_id, mac_master_key_id, entry_mac
		FROM (SELECT * FROM access_log ORDER BY entry_id DESC LIMIT ?) ORDER BY entry_id`, limit)
	if err != nil {
		return AccessLogVerification{}, err
	}
	var verification AccessLogVerification
	if len(records) == 0 {
		return verification, nil
	}

	var previousMAC []byte
	anchored := true
	err = s.db.QueryRowContext(ctx, `SELECT entry_mac FROM access_log WHERE entry_id < ? ORDER BY entry_id DESC LIMIT 1`, records[0].EntryID).Scan(&previousMAC)
	if errors.Is(err, sql.ErrNoRows) {
		anchored = false
	} else if err != nil {
		return AccessLogVerification{}, fmt.Errorf("read the access log entry before the verified range: %w", err)
	}

	unverifiableMasterKeys := map[string]bool{}
	for _, record := range records {
		if len(record.EntryMAC) == 0 {
			verification.UnsignedEntryCount++
			previousMAC = nil
			anchored = true
			continue
		}
		if !anchored {
			anchored = true
			previousMAC = record.EntryMAC
			verification.CheckedEntryCount++
			continue
		}
		key, err := s.keys.AccessLogMACKey(record.MACMasterKeyID)
		if err != nil {
			verification.UnverifiableEntryCount++
			if !unverifiableMasterKeys[record.MACMasterKeyID] {
				unverifiableMasterKeys[record.MACMasterKeyID] = true
				verification.UnverifiableMasterKeyIDs = append(verification.UnverifiableMasterKeyIDs, record.MACMasterKeyID)
			}
			previousMAC = record.EntryMAC
			continue
		}
		if !hmac.Equal(accessLogEntryMAC(key, previousMAC, record.Entry), record.EntryMAC) {
			verification.MismatchedEntryIDs = append(verification.MismatchedEntryIDs, record.EntryID)
		}
		verification.CheckedEntryCount++
		previousMAC = record.EntryMAC
	}
	return verification, nil
}
