// SPDX-License-Identifier: Apache-2.0
package pubsign_test

import (
	"encoding/json"
	"os"
	"testing"

	pubsign "github.com/pubsign/pubsign-go"
)

type vectorFile struct {
	Vectors []struct {
		ID            string            `json:"id"`
		CheckType     string            `json:"check_type"`
		Description   string            `json:"description"`
		ExpectedOK    bool              `json:"expected_ok"`
		ExpectedError string            `json:"expected_error"`
		Now           int64             `json:"now"`
		TargetDomain  string            `json:"target_domain"`
		Domain        string            `json:"domain"`
		DNSTxt        string            `json:"dns_txt"`
		DNSCNAME      string            `json:"dns_cname"`
		JWKSDoc       pubsign.JWKSDoc   `json:"jwks_doc"`
		Authority     string            `json:"authority"`
		Path          string            `json:"path"`
		Headers       map[string]string `json:"headers"`
		Body          string            `json:"body"`
	} `json:"vectors"`
}

func TestGoldenConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile("conformance/vectors.json")
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal vectors.json: %v", err)
	}
	if len(vf.Vectors) != 10 {
		t.Fatalf("expected 10 golden vectors, got %d", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			res := pubsign.CheckResponse(pubsign.ResponseInput{
				Domain:       v.Domain,
				DNSTxt:       v.DNSTxt,
				DNSCNAME:     v.DNSCNAME,
				JWKSDoc:      v.JWKSDoc,
				Authority:    v.Authority,
				Path:         v.Path,
				Headers:      v.Headers,
				Body:         []byte(v.Body),
				NowSec:       v.Now,
				TargetDomain: v.TargetDomain,
				CheckType:    v.CheckType,
			})
			if res.OK != v.ExpectedOK {
				t.Fatalf("%s (%s): got ok=%v (err=%q), want ok=%v", v.ID, v.Description, res.OK, res.Error, v.ExpectedOK)
			}
		})
	}
}
