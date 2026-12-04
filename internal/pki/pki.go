// Package pki is the private certificate authority that authenticates the
// control plane and its nodes to each other.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Lifetimes of issued certificates.
const (
	NodeLifetime   = 30 * 24 * time.Hour
	serverLifetime = 90 * 24 * time.Hour
	caLifetime     = 10 * 365 * 24 * time.Hour
)

// CA signs server and node certificates.
type CA struct {
	Cert *x509.Certificate
	PEM  []byte
	key  *ecdsa.PrivateKey
}

// NewKey creates a P-256 key and its PEM encoding.
func NewKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func encodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// LoadOrCreate reads the authority from dir, creating it on first use. Control
// plane replicas must share this directory.
func LoadOrCreate(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	certPEM, err := os.ReadFile(certPath)
	if errors.Is(err, os.ErrNotExist) {
		key, keyPEM, err := NewKey()
		if err != nil {
			return nil, err
		}
		n, err := serial()
		if err != nil {
			return nil, err
		}
		tpl := &x509.Certificate{
			SerialNumber: n, Subject: pkix.Name{CommonName: "OctoHorse CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(caLifetime),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(certPath, encodeCert(der), 0o644); err != nil {
			return nil, err
		}
		certPEM = encodeCert(der)
	} else if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("certificate authority: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("certificate authority key must be ECDSA")
	}
	return &CA{Cert: cert, PEM: certPEM, key: key}, nil
}

// Fingerprint identifies a certificate.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func (c *CA) sign(tpl *x509.Certificate, public any, lifetime time.Duration) ([]byte, *big.Int, error) {
	n, err := serial()
	if err != nil {
		return nil, nil, err
	}
	tpl.SerialNumber = n
	tpl.NotBefore = time.Now().Add(-5 * time.Minute)
	tpl.NotAfter = time.Now().Add(lifetime)
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.BasicConstraintsValid = true
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.Cert, public, c.key)
	return der, n, err
}

// Server issues a TLS server certificate for the given names and addresses.
func (c *CA) Server(names []string) (*tls.Certificate, error) {
	key, _, err := NewKey()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{Subject: pkix.Name{CommonName: "OctoHorse control plane"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, _, err := c.sign(tpl, &key.PublicKey, serverLifetime)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, c.Cert.Raw}, PrivateKey: key}, nil
}

// SignNode signs a node request. Only the public key is taken from the request;
// the identity is decided by the caller.
func (c *CA) SignNode(csrPEM []byte, nodeID string) (certPEM []byte, serialNumber string, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", errors.New("invalid certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", errors.New("invalid certificate request")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", errors.New("invalid certificate request signature")
	}
	if k, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, "", errors.New("node keys must be ECDSA P-256")
	}
	tpl := &x509.Certificate{Subject: pkix.Name{CommonName: nodeID}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, n, err := c.sign(tpl, csr.PublicKey, NodeLifetime)
	if err != nil {
		return nil, "", err
	}
	return encodeCert(der), n.String(), nil
}

// Request creates a new node key and certificate request.
func Request() (csrPEM, keyPEM []byte, err error) {
	key, keyPEM, err := NewKey()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), keyPEM, nil
}

// PinnedTLS verifies a server using only the fingerprint of its authority. It
// is used once, during enrollment, before the node holds the CA certificate.
func PinnedTLS(fingerprint, serverName string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Verification happens in VerifyConnection against the pinned root.
		InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) < 2 {
				return errors.New("server did not present its authority")
			}
			for _, candidate := range s.PeerCertificates[1:] {
				if Fingerprint(candidate.Raw) != fingerprint {
					continue
				}
				roots := x509.NewCertPool()
				roots.AddCert(candidate)
				_, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: serverName})
				return err
			}
			return errors.New("server authority does not match the join token")
		},
	}
}
