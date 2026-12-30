package demo

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBilling(t *testing.T) {
	ts := httptest.NewServer(Billing())
	t.Cleanup(ts.Close)
	s, err := sdk.NewClient(&sdk.Implementation{Name: "t"}, nil).Connect(context.Background(), &sdk.StreamableClientTransport{Endpoint: ts.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	res, _ := s.ListTools(context.Background(), nil)
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	if strings.Join(names, ",") != "get_invoice,list_invoices,refund_customer,send_receipt" {
		t.Fatalf("tools: %v", names)
	}
	r, err := s.CallTool(context.Background(), &sdk.CallToolParams{Name: "refund_customer", Arguments: map[string]any{"invoice_id": "INV-1001", "amount": 50}})
	if err != nil || r.IsError || !strings.Contains(r.Content[0].(*sdk.TextContent).Text, "No money moved") {
		t.Fatalf("%v %v", r, err)
	}
}
