package main

import (
	"os"
	"testing"
)

func TestProductionLogCommands(t *testing.T) {
	samples := map[string]string{
		"nginx_combined":  `192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 0 "-" "-"`,
		"aws_alb":         `http 2026-01-01T00:00:00Z app/example 192.0.2.1:5000 - 0 -1 -1 502 - 100 200 "GET http://example.test/ HTTP/1.1" "-" - -`,
		"cloudflare_json": `{"EdgeStartTimestamp":"2026-01-01T00:00:00Z","ClientIP":"192.0.2.1","ClientRequestMethod":"GET","ClientRequestURI":"/","EdgeResponseStatus":200,"ClientRequestUserAgent":"-","RayID":"1234567890abcdef"}`,
	}
	for format, line := range samples {
		t.Run(format, func(t *testing.T) {
			path := t.TempDir() + "/access"
			if err := os.WriteFile(path, []byte(line), 0600); err != nil {
				t.Fatal(err)
			}
			for _, command := range []string{"ingest", "replay"} {
				if err := run([]string{command, "--format", format, "--input", path, "--strict"}); err != nil {
					t.Fatalf("%s: %v", command, err)
				}
			}
		})
	}
}
