package store

import "github.com/fcf/api/internal/integrations"

// Aliases para ergonomia nos handlers (sem duplicar tipos).
type Connector = integrations.Connector
type Delivery = integrations.Delivery
type IntegrationEvent = integrations.Event

// Métodos de integrações na interface Store (Prompt 10).
// Implementados em memory.go e postgres_integrations.go.
