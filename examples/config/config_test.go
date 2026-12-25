package config_test

import (
	"os"
	"testing"
	"time"

	"github.com/0xauditx/trailglass/internal/config"
)

func TestExample(t *testing.T) {
	f, err := os.Open("trailglass.example.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if c.SessionTTL.Std() != 30*time.Minute || c.D01.Window.Std() != 2*time.Minute ||
		c.D02.Lifetime.Std() != 15*time.Minute || c.D02.ObservationWindow.Std() != time.Minute ||
		c.D02.AllowedIngestionLateness.Std() != 10*time.Second ||
		len(c.D03.Routes) != 2 || len(c.D04.Indicators) != 1 {
		t.Fatal("example is missing detector settings")
	}
}
