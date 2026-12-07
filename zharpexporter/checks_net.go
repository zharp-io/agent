package zharpexporter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ─── Ping ─────────────────────────────────────────────────────────────────────

// runPing asks the system's ping, which may send ICMP where the agent's own user can't.
func runPing(ctx context.Context, s pingSpec, timeout time.Duration) checkResult {
	if s.Count < 1 || s.Count > 10 {
		s.Count = 4
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Duration(s.Count)*time.Second+2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "ping", pingArgs(runtime.GOOS, s, timeout)...).CombinedOutput()
	stats, ok := parsePing(string(out))
	if !ok {
		msg := strings.TrimSpace(lastLine(string(out)))
		if msg == "" {
			msg = "ping gave no answer"
		}
		return down(msg)
	}
	data := map[string]any{"packetsSent": stats.sent, "packetLoss": stats.loss, "replies": parseReplies(string(out), stats.sent)}
	if stats.received == 0 {
		return checkResult{Status: "DOWN", Message: fmt.Sprintf("No replies from %s (%d sent)", s.Host, stats.sent), Data: data}
	}
	data["minRtt"], data["maxRtt"], data["jitter"] = stats.min, stats.max, stats.mdev
	return up(stats.avg, data)
}

func pingArgs(goos string, s pingSpec, timeout time.Duration) []string {
	secs := int(math.Max(1, math.Ceil(timeout.Seconds())))
	var args []string
	switch goos {
	case "windows":
		args = []string{"-n", strconv.Itoa(s.Count), "-w", strconv.Itoa(secs * 1000)}
		if s.TTL > 0 {
			args = append(args, "-i", strconv.Itoa(s.TTL))
		}
		if s.Size > 0 {
			args = append(args, "-l", strconv.Itoa(s.Size))
		}
	case "darwin":
		args = []string{"-c", strconv.Itoa(s.Count), "-W", strconv.Itoa(secs * 1000)}
		if s.TTL > 0 {
			args = append(args, "-m", strconv.Itoa(s.TTL))
		}
		if s.Size > 0 {
			args = append(args, "-s", strconv.Itoa(s.Size))
		}
	default:
		args = []string{"-c", strconv.Itoa(s.Count), "-W", strconv.Itoa(secs), "-i", "0.2"}
		if s.TTL > 0 {
			args = append(args, "-t", strconv.Itoa(s.TTL))
		}
		if s.Size > 0 {
			args = append(args, "-s", strconv.Itoa(s.Size))
		}
	}
	switch s.IPVersion {
	case "ipv4", "v4":
		args = append(args, "-4")
	case "ipv6", "v6":
		args = append(args, "-6")
	}
	return append(args, s.Host)
}

type pingStats struct {
	sent, received      int
	loss                float64
	min, avg, max, mdev float64
}

var (
	unixCounts = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)
	unixRtt    = regexp.MustCompile(`= ([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))? ms`)
	winCounts  = regexp.MustCompile(`Sent = (\d+), Received = (\d+)`)
	winRtt     = regexp.MustCompile(`Minimum = (\d+)ms, Maximum = (\d+)ms, Average = (\d+)ms`)
)

// parsePing reads the summary Linux, macOS and Windows ping print.
func parsePing(out string) (pingStats, bool) {
	var s pingStats
	if m := unixCounts.FindStringSubmatch(out); m != nil {
		s.sent, _ = strconv.Atoi(m[1])
		s.received, _ = strconv.Atoi(m[2])
		if r := unixRtt.FindStringSubmatch(out); r != nil {
			s.min, _ = strconv.ParseFloat(r[1], 64)
			s.avg, _ = strconv.ParseFloat(r[2], 64)
			s.max, _ = strconv.ParseFloat(r[3], 64)
			if r[4] != "" {
				s.mdev, _ = strconv.ParseFloat(r[4], 64)
			}
		}
	} else if m := winCounts.FindStringSubmatch(out); m != nil {
		s.sent, _ = strconv.Atoi(m[1])
		s.received, _ = strconv.Atoi(m[2])
		if r := winRtt.FindStringSubmatch(out); r != nil {
			s.min, _ = strconv.ParseFloat(r[1], 64)
			s.max, _ = strconv.ParseFloat(r[2], 64)
			s.avg, _ = strconv.ParseFloat(r[3], 64)
		}
	} else {
		return s, false
	}
	if s.sent > 0 {
		s.loss = math.Round(float64(s.sent-s.received)/float64(s.sent)*1000) / 10
	}
	return s, s.sent > 0
}

var (
	unixReply = regexp.MustCompile(`(?i)(\d+) bytes from .*?icmp_seq=(\d+) (?:ttl|hlim)=(\d+) time=([\d.]+) ?ms`)
	winReply  = regexp.MustCompile(`(?i)Reply from \S+?: (?:bytes=(\d+) )?time[=<]([\d.]+) ?ms(?: TTL=(\d+))?`)
	winLost   = regexp.MustCompile(`(?i)Request timed out|Destination (?:host|net) unreachable|General failure|TTL expired`)
)

// parseReplies lists each packet's reply (bytes, ttl, time) or that it was lost, the same
// shape the server's own ping sends (zharp-backend ping-replies.ts), for the "Last pings" table.
func parseReplies(out string, sent int) []map[string]any {
	const max = 10
	var got []map[string]any
	windows := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if m := unixReply.FindStringSubmatch(line); m != nil {
			got = append(got, reply(atoi(m[2]), m[1], m[3], m[4]))
		} else if m := winReply.FindStringSubmatch(line); m != nil {
			windows = true
			got = append(got, reply(len(got)+1, m[1], m[3], m[2]))
		} else if winLost.MatchString(line) && !strings.Contains(line, "Packets:") {
			windows = true
			got = append(got, map[string]any{"seq": len(got) + 1, "lost": true})
		}
	}
	if windows {
		return capReplies(got, max)
	}
	count := sent
	if len(got) > count {
		count = len(got)
	}
	if count > max {
		count = max
	}
	base, bySeq := 1, map[int]map[string]any{}
	for _, r := range got {
		if r["seq"].(int) == 0 {
			base = 0
		}
		bySeq[r["seq"].(int)] = r
	}
	for _, r := range got {
		if r["seq"].(int)-base >= count {
			return capReplies(got, max)
		}
	}
	list := make([]map[string]any, 0, count)
	for i := 0; i < count; i++ {
		if r, ok := bySeq[base+i]; ok {
			list = append(list, r)
		} else {
			list = append(list, map[string]any{"seq": base + i, "lost": true})
		}
	}
	return list
}

func reply(seq int, bytes, ttl, ms string) map[string]any {
	r := map[string]any{"seq": seq, "bytes": nil, "ttl": nil}
	if bytes != "" {
		r["bytes"] = atoi(bytes)
	}
	if ttl != "" {
		r["ttl"] = atoi(ttl)
	}
	r["ms"], _ = strconv.ParseFloat(ms, 64)
	return r
}

func capReplies(r []map[string]any, n int) []map[string]any {
	if len(r) > n {
		return r[:n]
	}
	return r
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// ─── Port ─────────────────────────────────────────────────────────────────────

var tlsPorts = map[int]bool{443: true, 465: true, 636: true, 853: true, 989: true, 990: true, 992: true, 993: true, 995: true, 5061: true, 6697: true, 8443: true}

func runPort(ctx context.Context, s portSpec, timeout time.Duration) checkResult {
	var r checkResult
	for attempt := 0; attempt <= s.Retries && attempt <= 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return r
			case <-time.After(time.Second):
			}
		}
		if s.Protocol == "udp" {
			r = udpPort(ctx, s, timeout)
		} else {
			r = tcpPort(ctx, s, timeout)
		}
		if r.Status == "UP" {
			if r.Data == nil {
				r.Data = map[string]any{}
			}
			r.Data["attempts"] = attempt + 1
			return r
		}
	}
	return r
}

func tcpPort(ctx context.Context, s portSpec, timeout time.Duration) checkResult {
	timings := map[string]any{}
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	ips := []string{s.Host}
	if net.ParseIP(s.Host) == nil {
		// Resolve first, so the page can show how long the lookup took apart from the connect.
		t := time.Now()
		found, err := net.DefaultResolver.LookupHost(ctx, s.Host)
		if err != nil || len(found) == 0 {
			return checkResult{Status: "DOWN", Message: "Couldn't resolve " + s.Host, Data: map[string]any{"transport": "tcp", "state": "unresolved"}}
		}
		timings["dns"] = ms(time.Since(t))
		ips = found
	}
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	// Each address in turn, as dialing the name would.
	for _, ip := range ips {
		if conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(s.Port))); err == nil {
			break
		}
	}
	if err != nil {
		return checkResult{Status: "DOWN", Message: dialMessage(addr, err), Data: map[string]any{"transport": "tcp", "state": dialState(err), "timings": timings}}
	}
	defer conn.Close()
	connectMs := ms(time.Since(start))
	timings["connect"] = connectMs
	data := map[string]any{"transport": "tcp", "state": "open", "timings": timings}
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		data["resolvedIp"] = host
	}

	var stream net.Conn = conn
	if s.TLS == "always" || (s.TLS != "never" && tlsPorts[s.Port]) {
		tc := tls.Client(conn, &tls.Config{ServerName: s.Host, InsecureSkipVerify: true})
		_ = tc.SetDeadline(time.Now().Add(timeout))
		t := time.Now()
		if err := tc.HandshakeContext(ctx); err != nil {
			data["state"] = "tls_error"
			return checkResult{Status: "DOWN", Message: "TLS handshake failed: " + err.Error(), Data: data}
		}
		timings["tls"] = ms(time.Since(t))
		st := tc.ConnectionState()
		info := map[string]any{"protocol": tlsVersionName(st.Version), "authorized": verified(st, s.Host)}
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			info["subject"] = leaf.Subject.CommonName
			info["validTo"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		data["tls"] = info
		stream = tc
	}

	if s.Send != "" || s.Expect != "" || s.ExpectData {
		_ = stream.SetDeadline(time.Now().Add(timeout))
		if s.Send != "" {
			if _, err := stream.Write([]byte(s.Send)); err != nil {
				data["state"] = "error"
				return checkResult{Status: "DOWN", Message: "Couldn't send: " + err.Error(), Data: data}
			}
		}
		buf := make([]byte, 4096)
		n, _ := stream.Read(buf)
		got := string(buf[:n])
		if n == 0 {
			data["state"] = "no_data"
			return checkResult{Status: "DOWN", Message: "The port accepted the connection but sent nothing", Data: data}
		}
		if s.Expect != "" && !strings.Contains(got, s.Expect) {
			data["state"] = "no_data"
			return checkResult{Status: "DOWN", Message: fmt.Sprintf("Expected %q in the reply", s.Expect), Data: data}
		}
	}
	return up(connectMs, data)
}

func udpPort(ctx context.Context, s portSpec, timeout time.Duration) checkResult {
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return checkResult{Status: "DOWN", Message: dialMessage(addr, err), Data: map[string]any{"transport": "udp", "state": dialState(err)}}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	payload := s.Send
	if payload == "" {
		payload = "\n"
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		return checkResult{Status: "DOWN", Message: err.Error(), Data: map[string]any{"transport": "udp", "state": "error"}}
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	ms := float64(time.Since(start).Microseconds()) / 1000
	switch {
	case err == nil && (s.Expect == "" || strings.Contains(string(buf[:n]), s.Expect)):
		return up(ms, map[string]any{"transport": "udp", "state": "open"})
	case err == nil:
		return checkResult{Status: "DOWN", Message: fmt.Sprintf("Expected %q in the reply", s.Expect), Data: map[string]any{"transport": "udp", "state": "no_data"}}
	case errors.Is(err, syscall.ECONNREFUSED):
		return checkResult{Status: "DOWN", Message: "Port unreachable", Data: map[string]any{"transport": "udp", "state": "refused"}}
	case s.Expect != "" || s.ExpectData:
		return checkResult{Status: "DOWN", Message: "No reply", Data: map[string]any{"transport": "udp", "state": "no_reply"}}
	default:
		// UDP says nothing when a datagram arrives: no "unreachable" back counts as open.
		return up(ms, map[string]any{"transport": "udp", "state": "sent"})
	}
}

func ms(d time.Duration) float64 { return math.Round(float64(d.Microseconds())/10) / 100 }

func dialState(err error) string {
	var ne net.Error
	switch {
	// Windows reports WSAECONNREFUSED, which isn't syscall.ECONNREFUSED.
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(err.Error(), "actively refused"), strings.Contains(err.Error(), "connection refused"):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "no such host"):
		return "unresolved"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	}
	return "error"
}

func dialMessage(addr string, err error) string {
	switch dialState(err) {
	case "refused":
		return addr + " refused the connection"
	case "timeout":
		return addr + " didn't answer in time"
	case "unresolved":
		return "Couldn't resolve " + strings.Split(addr, ":")[0]
	case "unreachable":
		return addr + " is unreachable from this network"
	}
	return err.Error()
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1"
	}
	return ""
}

// verified says whether the chain is trusted by the host's roots and matches the name.
func verified(st tls.ConnectionState, host string) bool {
	if len(st.PeerCertificates) == 0 {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := st.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	return err == nil
}
