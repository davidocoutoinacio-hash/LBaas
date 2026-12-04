package model

import (
	"strings"
	"testing"
	"time"
)

// Hostile documents reach the control plane; parsing them must stay cheap.
func TestHostileDocumentsFailFast(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c <= 'j'; c++ {
		p := string(c - 1)
		bomb += string(c) + ": &" + string(c) + " [" + strings.Repeat("*"+p+",", 8) + "*" + p + "]\n"
	}
	for name, doc := range map[string]string{
		"alias bomb": bomb,
		"nesting":    "pools: " + strings.Repeat("[", MaxDocumentSize-10),
		"too large":  strings.Repeat("#", MaxDocumentSize+1),
	} {
		start := time.Now()
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s took %s", name, took)
		}
	}
}
