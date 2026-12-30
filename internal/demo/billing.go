// Package demo is an invented billing system, an MCP server for a test setup: four tools over made-up invoices. It
// moves no money, sends no email and calls nothing outside; it's served on loopback, only when demo_billing is on.
package demo

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type invoice struct {
	ID       string  `json:"id"`
	Customer string  `json:"customer"`
	Amount   float64 `json:"amount"`
	Status   string  `json:"status"`
}

// Invented: no real customer is named here
var invoices = []invoice{
	{"INV-1001", "Acme Test Co", 120.00, "paid"},
	{"INV-1002", "Example Bakery", 48.50, "paid"},
	{"INV-1003", "Sample Studio", 940.00, "open"},
	{"INV-1004", "Placeholder Ltd", 310.25, "paid"},
}

type none struct{}

type byID struct {
	InvoiceID string `json:"invoice_id" jsonschema:"the invoice, e.g. INV-1001"`
}

type refund struct {
	InvoiceID string  `json:"invoice_id" jsonschema:"the invoice to refund"`
	Amount    float64 `json:"amount" jsonschema:"how much to refund, in dollars"`
}

func text(s string) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: s}}}
}

func find(id string) (invoice, bool) {
	i := slices.IndexFunc(invoices, func(x invoice) bool { return x.ID == id })
	if i < 0 {
		return invoice{}, false
	}
	return invoices[i], true
}

// Billing is the demo billing system's MCP endpoint.
func Billing() http.Handler {
	srv := sdk.NewServer(&sdk.Implementation{Name: "demo-billing", Version: "1"}, nil)
	sdk.AddTool(srv, &sdk.Tool{Name: "list_invoices", Description: "List invoices (demo data)"},
		func(context.Context, *sdk.CallToolRequest, none) (*sdk.CallToolResult, any, error) {
			var b strings.Builder
			for _, x := range invoices {
				fmt.Fprintf(&b, "%s  %s  $%.2f  %s\n", x.ID, x.Customer, x.Amount, x.Status)
			}
			return text(b.String()), nil, nil
		})
	sdk.AddTool(srv, &sdk.Tool{Name: "get_invoice", Description: "One invoice (demo data)"},
		func(_ context.Context, _ *sdk.CallToolRequest, a byID) (*sdk.CallToolResult, any, error) {
			x, ok := find(a.InvoiceID)
			if !ok {
				return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: "no such invoice"}}}, nil, nil
			}
			return text(fmt.Sprintf("%s for %s: $%.2f, %s", x.ID, x.Customer, x.Amount, x.Status)), nil, nil
		})
	sdk.AddTool(srv, &sdk.Tool{Name: "refund_customer", Description: "Refund a customer for an invoice (demo: nothing is paid)"},
		func(_ context.Context, _ *sdk.CallToolRequest, a refund) (*sdk.CallToolResult, any, error) {
			if _, ok := find(a.InvoiceID); !ok || a.Amount <= 0 {
				return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: "a known invoice and an amount over 0"}}}, nil, nil
			}
			return text(fmt.Sprintf("Demo: recorded a $%.2f refund on %s. No money moved.", a.Amount, a.InvoiceID)), nil, nil
		})
	sdk.AddTool(srv, &sdk.Tool{Name: "send_receipt", Description: "Send an invoice's receipt (demo: nothing is sent)"},
		func(_ context.Context, _ *sdk.CallToolRequest, a byID) (*sdk.CallToolResult, any, error) {
			if _, ok := find(a.InvoiceID); !ok {
				return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: "no such invoice"}}}, nil, nil
			}
			return text("Demo: a receipt for " + a.InvoiceID + " would be sent. No email was sent."), nil, nil
		})
	return sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, nil)
}
