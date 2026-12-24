package service

import (
	"testing"
)

func TestStampLabel_WithRunID(t *testing.T) {
	label := stampLabel("com.macnoise.testagent", "deadbeef01234567")
	if label != "com.macnoise.testagent.deadbeef01234567" {
		t.Errorf("stamped label = %q, want com.macnoise.testagent.deadbeef01234567", label)
	}
}

func TestStampLabel_WithoutRunID(t *testing.T) {
	label := stampLabel("com.macnoise.testagent", "")
	if label != "com.macnoise.testagent" {
		t.Errorf("unstamped label = %q, want com.macnoise.testagent", label)
	}
}
