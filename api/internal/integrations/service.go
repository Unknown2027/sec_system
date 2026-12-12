package integrations

import (
	"context"
	"fmt"
	"time"
)

// StoreLike é o subconjunto de store.Store usado pelo serviço (evita ciclo).
type StoreLike interface {
	Connectors(ctx context.Context, clientID string) ([]*Connector, error)
	PutDelivery(ctx context.Context, d *Delivery) (*Delivery, error)
	UpdateDelivery(ctx context.Context, d *Delivery) error
}

const MaxAttempts = 5

// Service despacha eventos para conectores do tenant com retry exponencial
// e Dead Letter Queue após MaxAttempts falhas.
type Service struct {
	Store     StoreLike
	Dispatch  *Dispatcher
	NewID     func(prefix string) string
	Backoff   func(attempt int) time.Duration
	OnDelivered func(ctx context.Context, d *Delivery)
}

func (svc *Service) newID() string {
	if svc.NewID != nil {
		return svc.NewID("del-")
	}
	return fmt.Sprintf("del-%d", time.Now().UnixNano())
}

func (svc *Service) backoff(attempt int) time.Duration {
	if svc.Backoff != nil {
		return svc.Backoff(attempt)
	}
	d := time.Second << attempt // 1s,2s,4s,8s,16s
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	return d
}

// DispatchEvent entrega a todos os conectores enabled que fazem match.
// Devolve as Delivery criadas (uma por conector).
func (svc *Service) DispatchEvent(ctx context.Context, ev Event) ([]*Delivery, error) {
	if svc.Store == nil || svc.Dispatch == nil {
		return nil, fmt.Errorf("serviço de integrações não configurado")
	}
	conns, err := svc.Store.Connectors(ctx, ev.ClientID)
	if err != nil {
		return nil, err
	}
	out := []*Delivery{}
	for _, c := range conns {
		if !c.MatchesEvent(ev) {
			continue
		}
		d := svc.deliverOnce(ctx, *c, ev)
		saved, err := svc.Store.PutDelivery(ctx, d)
		if err != nil {
			return out, err
		}
		out = append(out, saved)
		if saved.Status == "delivered" && svc.OnDelivered != nil {
			svc.OnDelivered(ctx, saved)
		}
	}
	return out, nil
}

func (svc *Service) deliverOnce(ctx context.Context, c Connector, ev Event) *Delivery {
	now := time.Now().UnixMilli()
	d := &Delivery{ID: svc.newID(), ClientID: ev.ClientID, ConnectorID: c.ID,
		EventType: ev.Type, Status: "queued", Attempts: 1, CreatedMs: now}
	res := svc.Dispatch.Deliver(ctx, c, ev)
	d.HTTPStatus = res.HTTPStatus
	if res.Err != nil {
		d.Error = res.Err.Error()
		if d.Attempts >= MaxAttempts {
			d.Status = "dead_letter"
		} else {
			d.Status = "failed"
			d.NextRetryMs = now + svc.backoff(d.Attempts).Milliseconds()
		}
		return d
	}
	d.Status = "delivered"
	return d
}

// RetryDelivery tenta novamente uma entrega falhada (respeita MaxAttempts).
func (svc *Service) RetryDelivery(ctx context.Context, c Connector, d *Delivery, ev Event) (*Delivery, error) {
	if d.ClientID != c.ClientID {
		return nil, fmt.Errorf("tenant divergente")
	}
	d.Attempts++
	res := svc.Dispatch.Deliver(ctx, c, ev)
	d.HTTPStatus = res.HTTPStatus
	if res.Err != nil {
		d.Error = res.Err.Error()
		if d.Attempts >= MaxAttempts {
			d.Status = "dead_letter"
			d.NextRetryMs = 0
		} else {
			d.Status = "failed"
			d.NextRetryMs = time.Now().UnixMilli() + svc.backoff(d.Attempts).Milliseconds()
		}
	} else {
		d.Status = "delivered"
		d.Error = ""
		d.NextRetryMs = 0
	}
	if err := svc.Store.UpdateDelivery(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

