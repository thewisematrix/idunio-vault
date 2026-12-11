package app

import (
	"bytes"
	"context"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/config"
)

const finalAnchorTimeout = 10 * time.Second

func (i *Instance) accessLogAnchorInterval() time.Duration {
	if i.cfg.AccessLogAnchorInterval <= 0 {
		return config.DefaultAccessLogAnchorInterval
	}
	return i.cfg.AccessLogAnchorInterval
}

func (i *Instance) lastAccessLogAnchorAt() time.Time {
	i.anchorMutex.Lock()
	defer i.anchorMutex.Unlock()
	return i.lastAnchorAt
}

func (i *Instance) anchorAccessLogInBackground(ctx context.Context) {
	if err := i.AnchorAccessLog(ctx); err != nil {
		i.logger.Warn("the access log anchor could not be written; it is retried on the next interval", "error", err)
	}
}

func (i *Instance) AnchorAccessLog(ctx context.Context) error {
	i.anchorMutex.Lock()
	defer i.anchorMutex.Unlock()
	if !i.lease.Held() {
		return nil
	}
	head, found, err := i.Store.AccessLogHead(ctx)
	if err != nil || !found {
		return err
	}
	if head.EntryID == i.lastAnchoredEntryID && bytes.Equal(head.EntryMAC, i.lastAnchoredEntryMAC) {
		return nil
	}
	anchor, err := i.Store.NewAccessLogAnchor(head, i.now())
	if err != nil {
		return err
	}
	if err := i.anchors.Put(ctx, anchor); err != nil {
		return err
	}
	i.lastAnchoredEntryID = head.EntryID
	i.lastAnchoredEntryMAC = head.EntryMAC
	i.lastAnchorAt = anchor.AnchoredAt
	return nil
}
