package entrydial

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func answerSet(q dnsmessage.Question) dnsmessage.Message {
	cname := dnsmessage.MustNewName("edge.unit.test.")
	resource := func(name dnsmessage.Name, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: body}
	}
	return dnsmessage.Message{
		Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{
			resource(q.Name, &dnsmessage.CNAMEResource{CNAME: cname}),
			resource(cname, &dnsmessage.AResource{A: [4]byte{198, 19, 3, 7}}),
			resource(dnsmessage.MustNewName("attacker.test."), &dnsmessage.AResource{A: [4]byte{17, 2, 3, 4}}),
			resource(cname, &dnsmessage.AResource{A: [4]byte{9, 8, 7, 6}}),
		},
	}
}

func localDoH(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "" || r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected DoH request")
		}
		var request dnsmessage.Message
		body, _ := io.ReadAll(r.Body)
		if request.Unpack(body) != nil || len(request.Questions) != 1 {
			t.Error("invalid DNS request")
			return
		}
		response := answerSet(request.Questions[0])
		data, err := response.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(data)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestDoHAnswers(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("entry.unit.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := answerSet(q)
	good, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if ips := answers(good, q); len(ips) != 1 || ips[0].String() != testIP {
		t.Fatalf("addresses %v", ips)
	}
	for i := 0; i < len(good); i++ {
		if len(answers(good[:i], q)) > 0 {
			t.Fatalf("accepted truncated packet at %d", i)
		}
	}
	for _, modify := range []func(*dnsmessage.Message){
		func(m *dnsmessage.Message) { m.Response = false },
		func(m *dnsmessage.Message) { m.Truncated = true },
		func(m *dnsmessage.Message) { m.ID = 42 },
		func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError },
		func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA },
		func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("wrong.test.") },
		func(m *dnsmessage.Message) { m.Questions = append(m.Questions, q) },
		func(m *dnsmessage.Message) { m.Answers[0].Body = &dnsmessage.CNAMEResource{CNAME: q.Name} },
	} {
		m := answerSet(q)
		modify(&m)
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if len(answers(b, q)) != 0 {
			t.Error("accepted unbound response")
		}
	}
}

func TestResolvePublicIPSkipsLiteralsAndLocalNames(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, host := range []string{"", "localhost", "mac.local", "router.home.arpa", "198.18.0.33", "2001:2::1", "127.0.0.1"} {
		if ip, ok := ResolvePublicIP(ctx, host, false); ok || ip.IsValid() {
			t.Fatalf("expected %q rejected locally, got %v", host, ip)
		}
	}
}
