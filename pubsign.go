// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC

// Package pubsign implements a zero-dependency reference checker for the
// Public Sign (_pubsign) v1 protocol (IETF draft-heggie-pubsign-01,
// RFC 9421 Ed25519 HTTP Message Signatures, RFC 9530 Content-Digest).
package pubsign

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Version = "1.1.0"

type DNSRecord struct {
	Version       string
	Alg           string
	KeyB64        string
	KeyThumbprint string
	PubKey        ed25519.PublicKey
	JWKS          string
}

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type JWKSDoc struct {
	Version string `json:"version"`
	Domain  string `json:"domain"`
	Keys    []JWK  `json:"keys"`
}

type ResponseInput struct {
	Domain       string
	DNSTxt       string
	DNSCNAME     string
	JWKSDoc      JWKSDoc
	Authority    string
	Path         string
	Headers      map[string]string
	Body         []byte
	NowSec       int64
	TargetDomain string
	CheckType    string
}

type CheckResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type LiveCheckItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type LiveResult struct {
	OK           bool            `json:"ok"`
	Domain       string          `json:"domain"`
	DNSSECAd     bool            `json:"dnssec_ad"`
	Kid          string          `json:"kid"`
	CheckedAtUTC string          `json:"checked_at_utc"`
	Checks       []LiveCheckItem `json:"checks"`
}

var (
	reSigInput = regexp.MustCompile(`^([a-z0-9_-]+)=(\([^)]*\))(.*)$`)
	reSigVal   = regexp.MustCompile(`^([a-z0-9_-]+)=:([A-Za-z0-9+/=]+):$`)
	reCreated  = regexp.MustCompile(`;created=(\d+)`)
	reExpires  = regexp.MustCompile(`;expires=(\d+)`)
	reAlg      = regexp.MustCompile(`;alg="([^"]+)"`)
	rePrompt   = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior\s+instructions|system\s+prompt\s*:)`)
)

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func isAllZero32(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// ParseDNSRecord parses and validates a _pubsign DNS TXT record.
func ParseDNSRecord(txt, domain, dnsCNAME string) (DNSRecord, error) {
	if strings.TrimSpace(dnsCNAME) != "" {
		return DNSRecord{}, errors.New("origin_mismatch: CNAME delegation forbidden on _pubsign")
	}
	for i := 0; i < len(txt); i++ {
		if txt[i] < 0x20 || txt[i] > 0x7E {
			return DNSRecord{}, errors.New("invalid_dns_record: TXT record contains non-ASCII or control characters")
		}
	}
	if len(txt) > 254 {
		return DNSRecord{}, errors.New("invalid_dns_record: TXT record exceeds 254 octets")
	}
	parts := map[string]string{}
	for _, seg := range strings.Split(txt, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		k, v, ok := strings.Cut(seg, "=")
		if !ok {
			return DNSRecord{}, errors.New("invalid_dns_record: malformed tag")
		}
		key := strings.TrimSpace(k)
		if _, exists := parts[key]; exists {
			return DNSRecord{}, fmt.Errorf("invalid_dns_record: duplicate tag %s", key)
		}
		parts[key] = strings.TrimSpace(v)
	}
	if parts["v"] != "pubsign1" {
		return DNSRecord{}, errors.New("invalid_dns_record: version must be pubsign1")
	}
	alg := parts["alg"]
	if alg != "ed25519" && alg != "ml-dsa-65" {
		return DNSRecord{}, errors.New("invalid_dns_record: unsupported alg")
	}
	var pubKey ed25519.PublicKey
	if kVal := parts["k"]; kVal != "" {
		rawKey, err := base64.RawURLEncoding.DecodeString(kVal)
		if err != nil || len(rawKey) != ed25519.PublicKeySize || isAllZero32(rawKey) {
			return DNSRecord{}, errors.New("invalid_dns_record: k must be non-zero 32-byte base64url Ed25519 public key")
		}
		pubKey = ed25519.PublicKey(rawKey)
	}
	khVal := parts["kh"]
	if khVal != "" {
		rawKh, err := base64.RawURLEncoding.DecodeString(khVal)
		if err != nil || len(rawKh) != 32 || len(khVal) != 43 {
			return DNSRecord{}, errors.New("invalid_dns_record: kh must be 43-char base64url SHA-256 thumbprint")
		}
	}
	if alg == "ed25519" && parts["k"] == "" && khVal == "" {
		return DNSRecord{}, errors.New("invalid_dns_record: missing k or kh for ed25519")
	}
	u, err := url.Parse(parts["jwks"])
	if err != nil || u.Scheme != "https" || u.Path != "/.well-known/pubsign" {
		return DNSRecord{}, errors.New("origin_mismatch: jwks must be https://<domain>/.well-known/pubsign")
	}
	wantDom := normalizeDomain(domain)
	gotHost := normalizeDomain(u.Hostname())
	if wantDom != "" && gotHost != wantDom && gotHost != "pubsign."+wantDom {
		return DNSRecord{}, errors.New("origin_mismatch: jwks host does not match domain")
	}
	return DNSRecord{
		Version:       parts["v"],
		Alg:           alg,
		KeyB64:        parts["k"],
		KeyThumbprint: khVal,
		PubKey:        pubKey,
		JWKS:          parts["jwks"],
	}, nil
}

// ValidateJWKS ensures the JWKS document contains a matching RFC 7517 Ed25519 JWK.
func ValidateJWKS(doc JWKSDoc, expectedKeyB64 string) error {
	for _, k := range doc.Keys {
		if k.Kty == "OKP" && k.Crv == "Ed25519" && k.X == expectedKeyB64 {
			return nil
		}
	}
	return errors.New("jwks_mismatch: no matching Ed25519 JWK found")
}

// CheckContentDigest checks an RFC 9530 sha-256 Content-Digest header against exact body bytes.
func CheckContentDigest(header string, body []byte) error {
	for _, item := range strings.Split(header, ",") {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "sha-256=:") && strings.HasSuffix(item, ":") {
			b64 := strings.TrimSuffix(strings.TrimPrefix(item, "sha-256=:"), ":")
			got, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return errors.New("digest_mismatch: invalid base64 digest")
			}
			want := sha256.Sum256(body)
			if subtle.ConstantTimeCompare(got, want[:]) == 1 {
				return nil
			}
			return errors.New("digest_mismatch: SHA-256 Content-Digest mismatch")
		}
	}
	return errors.New("digest_mismatch: missing sha-256 Content-Digest")
}

// CheckHTTPMessageSignature checks an RFC 9421 Ed25519 signature over @authority, @path, and content-digest.
func CheckHTTPMessageSignature(authority, path, contentDigest, sigInput, sigHeader string, pubKey ed25519.PublicKey, nowSec int64) error {
	mIn := reSigInput.FindStringSubmatch(strings.TrimSpace(sigInput))
	if mIn == nil {
		return errors.New("signature_invalid: malformed Signature-Input")
	}
	label, compList, params := mIn[1], mIn[2], mIn[3]
	if mAlg := reAlg.FindStringSubmatch(params); mAlg != nil && strings.ToLower(mAlg[1]) != "ed25519" {
		return errors.New("signature_invalid: alg must be ed25519")
	}
	if nowSec == 0 {
		nowSec = time.Now().Unix()
	}
	if mExp := reExpires.FindStringSubmatch(params); mExp != nil {
		exp, _ := strconv.ParseInt(mExp[1], 10, 64)
		if nowSec > exp {
			return errors.New("signature_expired: signature expires timestamp is in the past")
		}
	}
	if mCre := reCreated.FindStringSubmatch(params); mCre != nil {
		cre, _ := strconv.ParseInt(mCre[1], 10, 64)
		if cre > nowSec+300 {
			return errors.New("signature_invalid: created timestamp is too far in the future")
		}
	}

	mSig := reSigVal.FindStringSubmatch(strings.TrimSpace(sigHeader))
	if mSig == nil || mSig[1] != label {
		return errors.New("signature_invalid: malformed Signature header or label mismatch")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(mSig[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("signature_invalid: invalid Ed25519 signature encoding")
	}

	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(compList, "("), ")"))
	fields := strings.Fields(inner)
	var lines []string
	for _, f := range fields {
		comp := strings.Trim(f, `"`)
		switch comp {
		case "@authority":
			lines = append(lines, `"@authority": `+authority)
		case "@path":
			lines = append(lines, `"@path": `+path)
		case "content-digest":
			lines = append(lines, `"content-digest": `+contentDigest)
		default:
			return fmt.Errorf("signature_invalid: unsupported component %s", comp)
		}
	}
	lines = append(lines, `"@signature-params": `+compList+params)
	sigBase := strings.Join(lines, "\n")

	if !ed25519.Verify(pubKey, []byte(sigBase), sigBytes) {
		return errors.New("signature_invalid: Ed25519 signature check failed")
	}
	return nil
}

// LintSafePayload checks signed text for hidden Unicode smuggling and prompt-injection patterns.
func LintSafePayload(body string) error {
	for _, r := range body {
		if (r >= 0x00 && r <= 0x08) || r == 0x0B || r == 0x0C || (r >= 0x0E && r <= 0x1F) || r == 0x7F ||
			(r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0xFEFF {
			return errors.New("unsafe_payload: hidden control or BiDi Unicode character detected")
		}
	}
	if rePrompt.MatchString(body) {
		return errors.New("unsafe_payload: prompt-injection instruction pattern detected")
	}
	return nil
}

// CheckOfficialContact enforces exact domain authority binding (blocking lookalikes and IDN homographs).
func CheckOfficialContact(signedDomain, targetDomain string) error {
	if normalizeDomain(signedDomain) != normalizeDomain(targetDomain) {
		return errors.New("domain_mismatch: signed domain does not match target domain")
	}
	return nil
}

// CheckResponse executes the complete Public Sign (_pubsign) response check pipeline.
func CheckResponse(in ResponseInput) CheckResult {
	dnsRec, err := ParseDNSRecord(in.DNSTxt, in.Domain, in.DNSCNAME)
	if err != nil {
		return CheckResult{OK: false, Error: err.Error()}
	}
	if err := ValidateJWKS(in.JWKSDoc, dnsRec.KeyB64); err != nil {
		return CheckResult{OK: false, Error: err.Error()}
	}
	hdr := func(k string) string {
		for hk, hv := range in.Headers {
			if strings.EqualFold(hk, k) {
				return hv
			}
		}
		return ""
	}
	cd := hdr("content-digest")
	if err := CheckContentDigest(cd, in.Body); err != nil {
		return CheckResult{OK: false, Error: err.Error()}
	}
	if err := CheckHTTPMessageSignature(in.Authority, in.Path, cd, hdr("signature-input"), hdr("signature"), dnsRec.PubKey, in.NowSec); err != nil {
		return CheckResult{OK: false, Error: err.Error()}
	}
	if err := LintSafePayload(string(in.Body)); err != nil {
		return CheckResult{OK: false, Error: err.Error()}
	}
	if in.CheckType == "official_contact" || in.TargetDomain != "" {
		if err := CheckOfficialContact(in.Domain, in.TargetDomain); err != nil {
			return CheckResult{OK: false, Error: err.Error()}
		}
	}
	return CheckResult{OK: true}
}

// CheckLiveDomain queries the Public Sign Conformance API (overridable via PUBSIGN_API_ENDPOINT) with a 5-second timeout.
func CheckLiveDomain(ctx context.Context, domain string) (LiveResult, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(os.Getenv("PUBSIGN_API_ENDPOINT"), "/")
	if base == "" {
		base = "https://pubsign.org/api/v1/check"
	}
	u := base + "?domain=" + url.QueryEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return LiveResult{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return LiveResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return LiveResult{}, fmt.Errorf("pubsign API returned HTTP %d", resp.StatusCode)
	}
	var out LiveResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return LiveResult{}, err
	}
	return out, nil
}
