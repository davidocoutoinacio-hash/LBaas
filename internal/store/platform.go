package store

import "time"

// Settings are the preferences of an organization.
type Settings struct {
	WebhookURL    string `json:"webhookUrl,omitempty"`
	WebhookSecret string `json:"webhookSecret,omitempty"`
	BillingEmail  string `json:"billingEmail,omitempty"`
}

// Alert is a condition that needs attention.
type Alert struct {
	Key      string     `json:"key"` // identifies the condition
	Org      string     `json:"org"`
	Kind     string     `json:"kind"`
	Severity string     `json:"severity"` // info, warning or critical
	Target   string     `json:"target"`
	Message  string     `json:"message"`
	Since    time.Time  `json:"since"`
	Resolved *time.Time `json:"resolved,omitempty"`
}

// InvoiceLine is one charge.
type InvoiceLine struct {
	Description string `json:"description"`
	Cents       int64  `json:"cents"`
}

// Invoice charges one month of an organization.
type Invoice struct {
	ID       string        `json:"id"`
	Org      string        `json:"org"`
	Month    string        `json:"month"`
	Plan     string        `json:"plan"`
	Requests uint64        `json:"requests"`
	Currency string        `json:"currency"`
	Lines    []InvoiceLine `json:"lines"`
	Total    int64         `json:"totalCents"`
	Status   string        `json:"status"` // open, paid or void
	Issued   time.Time     `json:"issued"`
	Paid     *time.Time    `json:"paid,omitempty"`
	Session  string        `json:"paymentSession,omitempty"`
}

// Challenge is an ACME HTTP-01 answer shared by the nodes of a cluster.
type Challenge struct {
	Response string    `json:"response"`
	Expires  time.Time `json:"expires"`
}

// MaxResolvedAlerts bounds the alert history of an organization.
const MaxResolvedAlerts = 200
