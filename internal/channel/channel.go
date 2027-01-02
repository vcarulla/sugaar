// Package channel is the connection between agents and server: TLS 1.3 with a self-made certificate on
// each end. Each one checks the other's fingerprint, so no external authority is needed.
package channel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
)

const (
	JoinPath   = "/v1/join"
	ReportPath = "/v1/report"
	RenewPath  = "/v1/renew"
	CheckPath  = "/v1/check"
	Port       = 8788

	// Header with the server's current fingerprint, so that the agent knows when it changed.
	Header = "Sugaar-Identity"
	// Minutes between reports. The agent sends it empty to say that it understands it.
	PaceHeader = "Sugaar-Every"
	// Present when a person asked for a report now.
	AskedHeader = "Sugaar-Asked"
	// IdentityLife is how often each end renews its own.
	IdentityLife = 90 * 24 * time.Hour
)

// Paces are the minutes between reports that can be chosen. Neither end accepts anything else.
var Paces = []int{15, 60, 360, 720, 1440}

// DefaultPace is the one of an agent that was told nothing.
const DefaultPace = 360

// IsFingerprint tells whether the text looks like one.
func IsFingerprint(s string) bool { return fingerprintShape.MatchString(s) }

// NameOf is what the agent asks for when connecting, so that the server knows which identity to answer with.
func NameOf(fingerprint string) string { return fingerprint[:32] }

// NewIdentity creates a private key and its certificate, in PEM.
func NewIdentity() (string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", err
	}
	// The expiry adds nothing: what counts is the fingerprint, which renews itself (IdentityLife).
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "sugaar"}, NotBefore: time.Now().Add(-24 * time.Hour),
		NotAfter: time.Now().AddDate(30, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		return "", err
	}
	key, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})), nil
}

// Read turns PEM into a certificate ready to use.
func Read(identity string) (tls.Certificate, error) {
	return tls.X509KeyPair([]byte(identity), []byte(identity))
}

func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func FingerprintOf(identity string) (string, error) {
	c, err := Read(identity)
	if err != nil {
		return "", err
	}
	return Fingerprint(c.Certificate[0]), nil
}

// FromServer requires the agent to present a certificate. Which one, the handler decides.
// choose receives what the agent asked for; the name may be empty.
func FromServer(choose func(*tls.ClientHelloInfo) *tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return choose(h), nil }}
}

// FromAgent only accepts the server with that fingerprint.
func FromAgent(identity, server string) (*tls.Config, error) {
	c, err := Read(identity)
	if err != nil {
		return nil, err
	}
	if !IsFingerprint(server) {
		return nil, msg.E("The server's fingerprint is not valid")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{c}, ServerName: NameOf(server),
		// The usual check relies on external authorities. It is replaced by the exact fingerprint, which
		// VerifyConnection always checks, also when resuming a session.
		InsecureSkipVerify: true,
		VerifyConnection: func(e tls.ConnectionState) error {
			if len(e.PeerCertificates) == 0 ||
				subtle.ConstantTimeCompare([]byte(Fingerprint(e.PeerCertificates[0].Raw)), []byte(server)) != 1 {
				return msg.E("This is not the server that created the code")
			}
			return nil
		}}, nil
}

// Code carries everything a host needs to join.
type Code struct {
	Addresses []string `json:"a"`
	Server    string   `json:"s"` // fingerprint
	Token     string   `json:"t"` // single use
}

const prefix = "SUGAAR-"

var (
	fingerprintShape = regexp.MustCompile(`^[0-9a-f]{64}$`)
	addrShape        = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{3,260}$`)
)

func (c Code) String() string {
	b, _ := json.Marshal(c)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func ReadCode(s string) (c Code, err error) {
	wrong := msg.E("The code is not valid: copy all of it from Sugaar")
	s, has := strings.CutPrefix(strings.Join(strings.Fields(s), ""), prefix)
	b, err := base64.RawURLEncoding.DecodeString(s)
	if !has || err != nil || json.Unmarshal(b, &c) != nil || !IsFingerprint(c.Server) || c.Token == "" ||
		len(c.Addresses) == 0 || len(c.Addresses) > 10 {
		return c, wrong
	}
	for _, d := range c.Addresses {
		if _, _, err := net.SplitHostPort(d); err != nil || !addrShape.MatchString(d) {
			return c, wrong
		}
	}
	return c, nil
}

func NewToken() (token, summary string) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, Fingerprint([]byte(token))
}

var cgnat = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)} // used by Tailscale

// Internal tells whether an address belongs to a private network.
func Internal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}
