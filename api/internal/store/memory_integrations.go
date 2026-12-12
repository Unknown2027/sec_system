package store

import (
	"context"
	"sort"
)

func cloneConnector(c *Connector) *Connector {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Events = append([]string(nil), c.Events...)
	cp.SMTPTo = append([]string(nil), c.SMTPTo...)
	if c.Headers != nil {
		cp.Headers = map[string]string{}
		for k, v := range c.Headers {
			cp.Headers[k] = v
		}
	}
	return &cp
}

func cloneDelivery(d *Delivery) *Delivery {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

func (s *MemoryStore) PutConnector(_ context.Context, c *Connector) (*Connector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connectors[c.ClientID] == nil {
		s.connectors[c.ClientID] = map[string]*Connector{}
	}
	cp := cloneConnector(c)
	if cp.CreatedMs == 0 {
		cp.CreatedMs = nowMs()
	}
	cp.UpdatedMs = nowMs()
	s.connectors[c.ClientID][cp.ID] = cp
	return cloneConnector(cp), nil
}

func (s *MemoryStore) Connectors(_ context.Context, clientID string) ([]*Connector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*Connector{}
	for _, c := range s.connectors[clientID] {
		out = append(out, cloneConnector(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedMs < out[j].CreatedMs })
	return out, nil
}

func (s *MemoryStore) ConnectorByID(_ context.Context, clientID, id string) (*Connector, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.connectors[clientID][id]
	if !ok {
		return nil, false, nil
	}
	return cloneConnector(c), true, nil
}

func (s *MemoryStore) DeleteConnector(_ context.Context, clientID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.connectors[clientID][id]; !ok {
		return false, nil
	}
	delete(s.connectors[clientID], id)
	return true, nil
}

func (s *MemoryStore) PutDelivery(_ context.Context, d *Delivery) (*Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deliveries[d.ClientID] == nil {
		s.deliveries[d.ClientID] = map[string]*Delivery{}
	}
	cp := cloneDelivery(d)
	if cp.CreatedMs == 0 {
		cp.CreatedMs = nowMs()
	}
	cp.UpdatedMs = nowMs()
	s.deliveries[d.ClientID][cp.ID] = cp
	return cloneDelivery(cp), nil
}

func (s *MemoryStore) Deliveries(_ context.Context, clientID, connectorID string, limit int) ([]*Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*Delivery{}
	for _, d := range s.deliveries[clientID] {
		if connectorID == "" || d.ConnectorID == connectorID {
			out = append(out, cloneDelivery(d))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedMs > out[j].CreatedMs })
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

func (s *MemoryStore) UpdateDelivery(_ context.Context, d *Delivery) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deliveries[d.ClientID] == nil {
		s.deliveries[d.ClientID] = map[string]*Delivery{}
	}
	cp := cloneDelivery(d)
	cp.UpdatedMs = nowMs()
	s.deliveries[d.ClientID][cp.ID] = cp
	return nil
}

func (s *MemoryStore) DeadLetters(_ context.Context, clientID string) ([]*Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*Delivery{}
	for _, d := range s.deliveries[clientID] {
		if d.Status == "dead_letter" {
			out = append(out, cloneDelivery(d))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedMs > out[j].CreatedMs })
	return out, nil
}
