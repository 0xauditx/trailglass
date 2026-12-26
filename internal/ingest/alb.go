package ingest

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0xauditx/trailglass/internal/event"
)

// Parse fields through ssl_protocol. AWS appends new fields at the end.
var albLine = regexp.MustCompile(`^(?:http|https|h2|grpcs|ws|wss) (\S+) \S+ (\S+) \S+ (?:\S+ ){3}([1-5][0-9]{2}) ([1-5][0-9]{2}|-) [0-9]+ [0-9]+ ` +
	requestField + ` (` + quotedField + `) ([A-Za-z0-9_.-]+) ([A-Za-z0-9_.-]+)(?: [^\r\n]*)?\s*$`)

func (g Gateway) AWSALB(line []byte) (AccessRecord, error) {
	if len(line) > event.MaxBytes {
		return AccessRecord{}, event.ErrInvalid
	}
	m := albLine.FindStringSubmatch(string(line))
	if m == nil {
		return AccessRecord{}, event.ErrInvalid
	}
	at, err := time.Parse(time.RFC3339Nano, m[1])
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	// Some ALB records append the client port to an unbracketed IPv6 address.
	addr := m[2]
	if !strings.HasPrefix(addr, "[") && strings.Count(addr, ":") > 1 {
		i := strings.LastIndexByte(addr, ':')
		addr = "[" + addr[:i] + "]" + addr[i:]
	}
	client, err := netip.ParseAddrPort(addr)
	if err != nil {
		return AccessRecord{}, event.ErrInvalid
	}
	status, _ := strconv.Atoi(m[3])
	r, err := g.access(line, event.Event{Source: "aws_alb", EventTime: at, Method: strings.Clone(m[5]), Status: status}, client.Addr(), m[6], m[7][1:len(m[7])-1])
	if err != nil {
		return AccessRecord{}, err
	}
	if m[4] != "-" {
		r.TargetStatus, _ = strconv.Atoi(m[4])
	}
	if m[8] != "-" {
		r.TLSCipher = strings.Clone(m[8])
	}
	if m[9] != "-" {
		r.TLSProtocol = strings.Clone(m[9])
	}
	return r, nil
}

func (g Gateway) ParseAWSALB(line []byte) (event.Event, error) {
	r, err := g.AWSALB(line)
	return r.Event, err
}
