// Copyright 2026 The casbin Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package gordp is a pure-Go RDP client, built for the Casvisor gateway to
// connect to Windows hosts without the FreeRDP/guacd C stack. The gateway
// authenticates on the user's behalf and relays the screen to the browser, so
// the password never leaves the gateway.
//
// This is an early build. The connection chain up through CredSSP (NLA) works;
// MCS, capability exchange and the graphics path are being added on top.
package gordp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/casvisor/gordp/bitmap"
	"github.com/casvisor/gordp/mcs"
	"github.com/casvisor/gordp/nla"
	"github.com/casvisor/gordp/pdu"
	"github.com/casvisor/gordp/rdpdr"
	"github.com/casvisor/gordp/sec"
	"github.com/casvisor/gordp/tpkt"
	"github.com/casvisor/gordp/x224"
)

// Option configures a Client.
type Option func(*Client)

// WithTimeout sets the dial and handshake timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.timeout = d }
}

// WithServerCertFingerprint pins the server's certificate. When set, the TLS
// handshake requires the server certificate to match this SHA-256 fingerprint.
// When empty, the certificate is accepted without verification (RDP hosts
// almost always use self-signed certificates); pin per asset in production.
func WithServerCertFingerprint(sha256hex string) Option {
	return func(c *Client) { c.certFingerprint = sha256hex }
}

// WithStandardRDPSecurity lets the client fall back to Standard RDP Security
// (MS-RDPBCGR 5.3) when the server's security layer is set to RDP and it
// refuses TLS. The traffic is then encrypted with RC4 and the server is only
// authenticated by the fingerprint of its RSA key, so it is off by default;
// with a pinned fingerprint a server that used TLS before cannot be
// downgraded, because the key's fingerprint differs from the certificate's.
func WithStandardRDPSecurity() Option {
	return func(c *Client) { c.standardSecurity = true }
}

// WithLegacyTLS lets the client retry a failed TLS handshake with TLS 1.0 and
// 1.1 and the RSA key exchange, 3DES and RC4 cipher suites, for old Windows
// servers that never got TLS 1.2 or its cipher suites. Servers that complete
// the TLS 1.2 handshake never see the legacy offer, and the certificate is
// still checked against the pinned fingerprint.
func WithLegacyTLS() Option {
	return func(c *Client) { c.legacyTLS = true }
}

// WithDialer opens the connection to the host with dial instead of a direct
// TCP connection, e.g. through an SSH jump host.
func WithDialer(dial func(network, addr string) (net.Conn, error)) Option {
	return func(c *Client) { c.dial = dial }
}

// Client is a connection to one RDP host.
type Client struct {
	addr            string
	creds           nla.Credentials
	timeout         time.Duration
	certFingerprint string
	dial            func(network, addr string) (net.Conn, error)

	standardSecurity bool
	legacyTLS        bool
	// fingerprint is the SHA-256 of the server's TLS certificate, or of its
	// RSA key under Standard RDP Security.
	fingerprint string

	width   uint16
	height  uint16
	scale   uint32
	active  bool
	shareID uint32

	// pendingWidth/pendingHeight hold a desktop size requested via Resize; the
	// server honors it with a deactivate-reactivate sequence that the pump then
	// applies to width/height and the framebuffer.
	pendingWidth  uint16
	pendingHeight uint16

	conn    net.Conn
	tpkt    *tpkt.Layer
	x224    *x224.Layer
	mcs     *mcs.Layer
	vc      *vcState
	fpReasm pdu.FastPathReassembler
	fb      *image.RGBA
	lastBpp int

	gfx        *gfxState
	channelErr error

	recv      chan received
	done      chan struct{}
	closeOnce sync.Once
	pointers  map[int]*Pointer

	// OnBitmap, if set, is called with the decoded rectangles of each bitmap
	// update after they are composited, for streaming changed regions to a
	// viewer.
	OnBitmap func(rects []bitmap.Rect)
	// OnFastPath, if set, is called with the code and raw data of every
	// reassembled fast-path update, for session recording.
	OnFastPath func(code byte, data []byte)
	// OnClipboard, if set, is called with text copied to the remote host's
	// clipboard, for syncing it to the local or browser clipboard.
	OnClipboard func(text string)
	// OnClipboardData, if set, is called with what was copied on the remote
	// host: text, an image, or a list of files whose contents are read with
	// ReadClipboardFile. It replaces OnClipboard.
	OnClipboardData func(data *Clipboard)
	// OnClipboardOffered, if set, is called when the remote host has taken the
	// clipboard offered with SetClipboardData, so pasting there gets it.
	OnClipboardOffered func()
	// OnGFXPDU, if set, is called with every decompressed graphics pipeline
	// PDU (header included) before it is handled, for session recording.
	OnGFXPDU func(pdu []byte)
	// OnPointer, if set, is called when the remote session changes the mouse
	// cursor shape.
	OnPointer func(p *Pointer)
	// OnDriveEvent, if set, is called for every auditable file operation the
	// remote session performs on a redirected drive.
	OnDriveEvent func(drive string, ev rdpdr.Event)

	driveConfigs []Drive
	drives       []*rdpdr.Drive
}

// WithDesktopSize sets the desktop resolution requested from the server.
func WithDesktopSize(width, height uint16) Option {
	return func(c *Client) {
		c.width = width
		c.height = height
	}
}

// WithScaleFactor asks the server to scale the desktop by percent (100 to 500),
// the way the Windows client follows the local display scaling. A viewer on a
// high-DPI screen requests its physical pixel size and its scale factor, so the
// remote desktop is sharp and its text is the usual size.
func WithScaleFactor(percent int) Option {
	return func(c *Client) {
		if percent >= 100 && percent <= 500 {
			c.scale = uint32(percent)
		}
	}
}

// WithSPNEGO carries the NLA/CredSSP authentication inside SPNEGO/Negotiate
// tokens, the way the Windows client does, instead of raw NTLM. Use it for
// servers that require the Negotiate security package; the default raw-NTLM path
// works against standard Windows hosts.
func WithSPNEGO() Option {
	return func(c *Client) {
		c.creds.UseSPNEGO = true
	}
}

// NewClient creates a client for addr ("host:port"). Domain may be empty.
func NewClient(addr, domain, username, password string, opts ...Option) *Client {
	c := &Client{
		addr:    addr,
		creds:   nla.Credentials{Domain: domain, Username: username, Password: password},
		timeout: 15 * time.Second,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Connect runs the handshake: TCP, the X.224 negotiation, then either TLS and
// the CredSSP exchange that authenticates and delegates the password, or
// Standard RDP Security when the server only allows that and the client
// permits it. MCS, the login, licensing and the capability exchange follow.
func (c *Client) Connect() error {
	if err := c.initDrives(); err != nil {
		return fmt.Errorf("gordp: drive: %w", err)
	}
	standard, tlsConn, err := c.negotiate()
	if err != nil {
		return err
	}

	if !standard {
		if err := c.verifyCert(tlsConn); err != nil {
			_ = tlsConn.Close()
			return err
		}
		c.conn = tlsConn
		c.tpkt.SetConn(tlsConn)

		if c.x224.SelectedProtocol&x224.ProtocolHybrid != 0 {
			if err := nla.Authenticate(tlsConn, c.creds); err != nil {
				_ = tlsConn.Close()
				return err
			}
		}
	}

	// MCS: GCC conference create, erect domain, attach user, join channels.
	c.vc = &vcState{requested: requestedChannels()}
	c.mcs = mcs.New(c.x224)
	cfg := mcs.ClientConfig{
		DesktopWidth:     c.width,
		DesktopHeight:    c.height,
		ScaleFactor:      c.scale,
		GFX:              c.gfx != nil,
		SelectedProtocol: c.x224.SelectedProtocol,
		Channels:         c.vc.requested,
	}
	if standard {
		cfg.EncryptionMethods = sec.ClientMethods
	}
	if err := c.mcs.Connect(cfg); err != nil {
		_ = c.conn.Close()
		return err
	}
	c.initChannels()

	if standard {
		if err := c.exchangeKeys(); err != nil {
			_ = c.conn.Close()
			return err
		}
	}

	// Client Info PDU (login) on the I/O channel, then the licensing exchange.
	info := pdu.BuildClientInfoBody(pdu.LoginInfo{
		Domain:   c.creds.Domain,
		Username: c.creds.Username,
		Password: c.creds.Password,
	})
	if err := c.mcs.SendSec(c.mcs.Server.IOChannelID, sec.FlagInfoPkt, true, info); err != nil {
		_ = c.conn.Close()
		return fmt.Errorf("gordp: send client info: %w", err)
	}
	if err := c.licensing(); err != nil {
		_ = c.conn.Close()
		return err
	}

	// Capability exchange (demand/confirm active) and finalization.
	if err := c.activate(); err != nil {
		_ = c.conn.Close()
		return err
	}

	// Clear the handshake deadline; from here on PDUs are read in the
	// background and the pump waits on them.
	_ = c.conn.SetDeadline(time.Time{})
	c.startReader()
	return nil
}

// sendIO sends a share PDU on the I/O channel.
func (c *Client) sendIO(sharePDU []byte) error {
	return c.mcs.Send(c.mcs.Server.IOChannelID, sharePDU)
}

// activate runs the capability exchange and connection finalization: it waits
// for the server Demand Active, sends Confirm Active and the synchronize /
// control / font-list sequence, and waits for the server Font Map that marks
// the session active.
func (c *Client) activate() error {
	shareID, err := c.waitDemandActive()
	if err != nil {
		return err
	}
	c.shareID = shareID

	width, height := c.width, c.height
	if width == 0 {
		width = 1024
	}
	if height == 0 {
		height = 768
	}
	user := c.mcs.UserID

	if err := c.sendIO(pdu.BuildConfirmActive(user, shareID, width, height)); err != nil {
		return fmt.Errorf("gordp: send confirm active: %w", err)
	}
	for _, p := range [][]byte{
		pdu.BuildSynchronize(user, shareID, c.mcs.Server.IOChannelID),
		pdu.BuildControlCooperate(user, shareID),
		pdu.BuildControlRequest(user, shareID),
		pdu.BuildFontList(user, shareID),
	} {
		if err := c.sendIO(p); err != nil {
			return fmt.Errorf("gordp: send finalization pdu: %w", err)
		}
	}

	return c.waitFontMap()
}

// reactivate re-runs the capability exchange after the server re-sends Demand
// Active, which it does to apply a desktop resize. It adopts the pending size,
// reallocates the framebuffer, and sends Confirm Active and the finalization
// PDUs; the server then repaints at the new size.
func (c *Client) reactivate(body []byte) error {
	da, err := pdu.ParseDemandActive(body)
	if err != nil {
		return err
	}
	c.shareID = da.ShareID
	if c.pendingWidth != 0 {
		c.width = c.pendingWidth
	}
	if c.pendingHeight != 0 {
		c.height = c.pendingHeight
	}
	c.pendingWidth, c.pendingHeight = 0, 0
	c.initFramebuffer()

	width, height := c.width, c.height
	if width == 0 {
		width = 1024
	}
	if height == 0 {
		height = 768
	}
	user := c.mcs.UserID
	if err := c.sendIO(pdu.BuildConfirmActive(user, c.shareID, width, height)); err != nil {
		return fmt.Errorf("gordp: reactivate confirm active: %w", err)
	}
	for _, p := range [][]byte{
		pdu.BuildSynchronize(user, c.shareID, c.mcs.Server.IOChannelID),
		pdu.BuildControlCooperate(user, c.shareID),
		pdu.BuildControlRequest(user, c.shareID),
		pdu.BuildFontList(user, c.shareID),
	} {
		if err := c.sendIO(p); err != nil {
			return fmt.Errorf("gordp: reactivate finalization pdu: %w", err)
		}
	}
	return nil
}

func (c *Client) waitDemandActive() (uint32, error) {
	for i := 0; i < 16; i++ {
		_, msg, err := c.mcs.Receive()
		if err != nil {
			return 0, fmt.Errorf("gordp: read demand active: %w", err)
		}
		if msg.FastPath {
			continue
		}
		sc, err := pdu.ReadShareControl(msg.Payload)
		if err != nil {
			return 0, err
		}
		switch sc.PduType {
		case pdu.PdutypeDemandActive:
			da, err := pdu.ParseDemandActive(sc.Body)
			if err != nil {
				return 0, err
			}
			return da.ShareID, nil
		case pdu.PdutypeDeactivateAll:
			continue
		}
	}
	return 0, fmt.Errorf("gordp: did not receive demand active")
}

func (c *Client) waitFontMap() error {
	for i := 0; i < 16; i++ {
		_, msg, err := c.mcs.Receive()
		if err != nil {
			return fmt.Errorf("gordp: read font map: %w", err)
		}
		if msg.FastPath {
			continue
		}
		sc, err := pdu.ReadShareControl(msg.Payload)
		if err != nil {
			return err
		}
		if sc.PduType != pdu.PdutypeData {
			continue
		}
		sd, err := pdu.ReadShareData(sc.Body)
		if err != nil {
			return err
		}
		if sd.PduType2 == pdu.Pdutype2FontMap {
			c.active = true
			return nil
		}
	}
	return fmt.Errorf("gordp: did not receive font map")
}

// licensing reads licensing PDUs until the server lets the session proceed,
// answering a License Request and a Platform Challenge when the server runs
// the licensing exchange (MS-RDPELE) instead of accepting the client at once.
func (c *Client) licensing() error {
	var keys *licenseKeys
	for i := 0; i < 8; i++ {
		_, msg, err := c.mcs.Receive()
		if err != nil {
			return fmt.Errorf("gordp: read licensing: %w", err)
		}
		if msg.FastPath {
			continue
		}
		payload := msg.Payload
		encrypt := false
		if c.mcs.Sec != nil {
			encrypt = msg.SecFlags&sec.FlagLicenseEncrypt != 0
		} else {
			if len(payload) < 4 {
				return fmt.Errorf("gordp: licensing pdu too short")
			}
			payload = payload[4:] // basic security header
		}
		m, err := pdu.ReadLicensing(payload)
		if err != nil {
			return err
		}
		if m.Done {
			return nil
		}
		var reply []byte
		switch m.Type {
		case pdu.LicenseRequest:
			if keys, reply, err = c.newLicenseRequest(m); err != nil {
				return err
			}
		case pdu.PlatformChallenge:
			if keys == nil {
				return fmt.Errorf("license: platform challenge before a license request")
			}
			reply = keys.challengeResponse(m.EncryptedChallenge, c.creds.Username)
		default:
			continue
		}
		if err := c.mcs.SendSec(c.mcs.Server.IOChannelID, sec.FlagLicensePkt, encrypt, reply); err != nil {
			return fmt.Errorf("gordp: send licensing: %w", err)
		}
	}
	return fmt.Errorf("gordp: licensing did not complete")
}

// clientName is the client and machine name the server sees.
const clientName = "gordp"

type licenseKeys struct {
	macSalt []byte
	key     []byte
}

func (c *Client) newLicenseRequest(m *pdu.LicenseMessage) (*licenseKeys, []byte, error) {
	cert := m.ServerCertificate
	if len(cert) == 0 {
		cert = c.mcs.Server.ServerCertificate
	}
	if len(cert) == 0 {
		return nil, nil, fmt.Errorf("license: the server sent no certificate for the licensing exchange")
	}
	pub, err := sec.ParseServerCertificate(cert)
	if err != nil {
		return nil, nil, fmt.Errorf("license: server certificate: %w", err)
	}
	clientRandom := make([]byte, 32)
	preMaster := make([]byte, 48)
	if _, err := rand.Read(clientRandom); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(preMaster); err != nil {
		return nil, nil, err
	}
	encrypted := append(sec.RSAEncrypt(pub, preMaster), make([]byte, 8)...)
	macSalt, key := sec.LicenseKeys(clientRandom, m.ServerRandom, preMaster)
	reply := pdu.BuildNewLicenseRequest(clientRandom, encrypted, c.creds.Username, clientName)
	return &licenseKeys{macSalt: macSalt, key: key}, reply, nil
}

// challengeResponse decrypts the platform challenge and answers it with the
// client's hardware ID, both encrypted and covered by one MAC.
func (k *licenseKeys) challengeResponse(encryptedChallenge []byte, user string) []byte {
	challenge := sec.RC4(k.key, encryptedChallenge)
	data := pdu.PlatformChallengeResponseData(challenge)
	sum := sha256.Sum256([]byte(clientName + "/" + user))
	hwid := make([]byte, 20)
	binary.LittleEndian.PutUint32(hwid, pdu.PlatformID)
	copy(hwid[4:], sum[:16])
	mac := sec.LicenseMAC(k.macSalt, append(bytes.Clone(data), hwid...))
	return pdu.BuildPlatformChallengeResponse(sec.RC4(k.key, data), sec.RC4(k.key, hwid), mac)
}

// Active reports whether the capability exchange and finalization completed, so
// the session is ready to receive graphics updates.
func (c *Client) Active() bool {
	return c.active
}

// UserChannel returns the MCS user channel assigned by the server, valid after
// Connect.
func (c *Client) UserChannel() uint16 {
	if c.mcs == nil {
		return 0
	}
	return c.mcs.UserID
}

// IOChannel returns the MCS I/O channel, valid after Connect.
func (c *Client) IOChannel() uint16 {
	if c.mcs == nil || c.mcs.Server == nil {
		return 0
	}
	return c.mcs.Server.IOChannelID
}

// Close closes the connection.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		if c.done != nil {
			close(c.done)
		}
	})
	c.closeDrives()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// SelectedProtocol reports which security protocol the server chose.
func (c *Client) SelectedProtocol() uint32 {
	return c.x224.SelectedProtocol
}

// dialServer opens the TCP connection and the TPKT and X.224 layers on it.
// negotiate opens the connection and settles the security layer: CredSSP or
// TLS with TLS 1.2, then, when the TLS handshake fails, TLS with the legacy
// versions and cipher suites, then Standard RDP Security, each as far as the
// options allow. It returns the TLS connection, or reports that the
// connection uses Standard RDP Security.
func (c *Client) negotiate() (bool, *tls.Conn, error) {
	tcp, err := c.dialServer()
	if err != nil {
		return false, nil, err
	}

	// Offer CredSSP (and plain TLS as a fallback the server may downgrade to).
	err = c.x224.Connect(x224.ProtocolHybrid | x224.ProtocolSSL)
	if errors.Is(err, x224.ErrStandardRDPSecurity) && c.standardSecurity {
		// The server answered with a failure and closes the connection, so
		// ask again for Standard RDP Security on a new one.
		_ = tcp.Close()
		return true, nil, c.connectStandard()
	}
	if err != nil {
		_ = tcp.Close()
		return false, nil, err
	}
	if c.x224.SelectedProtocol&(x224.ProtocolSSL|x224.ProtocolHybrid|x224.ProtocolHybridEx) == 0 {
		if !c.standardSecurity {
			_ = tcp.Close()
			return false, nil, x224.ErrStandardRDPSecurity
		}
		c.conn = tcp
		return true, nil, nil
	}

	tlsConn, err := c.handshakeTLS(tcp, false)
	if err == nil {
		return false, tlsConn, nil
	}
	if c.legacyTLS {
		// A failed handshake leaves the connection unusable, so negotiate
		// again on a new one.
		if tlsConn, err = c.retryLegacyTLS(); err == nil {
			return false, tlsConn, nil
		}
	} else {
		err = fmt.Errorf("%w; the server may only support TLS 1.0 or 1.1 or legacy cipher suites, which are not enabled on the client", err)
	}
	if c.standardSecurity {
		// A server whose TLS is broken may still accept Standard RDP
		// Security when it does not require Network Level Authentication.
		stdErr := c.connectStandard()
		if stdErr == nil {
			return true, nil, nil
		}
		err = fmt.Errorf("%w; standard RDP security: %v", err, stdErr)
	}
	return false, nil, err
}

// retryLegacyTLS negotiates CredSSP or TLS again on a new connection and runs
// the TLS handshake with the legacy versions and cipher suites.
func (c *Client) retryLegacyTLS() (*tls.Conn, error) {
	tcp, err := c.dialServer()
	if err != nil {
		return nil, err
	}
	if err = c.x224.Connect(x224.ProtocolHybrid | x224.ProtocolSSL); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	if c.x224.SelectedProtocol&(x224.ProtocolSSL|x224.ProtocolHybrid|x224.ProtocolHybridEx) == 0 {
		_ = tcp.Close()
		return nil, fmt.Errorf("gordp: the server selected standard RDP security on the second attempt")
	}
	return c.handshakeTLS(tcp, true)
}

// connectStandard asks for Standard RDP Security on a new connection.
func (c *Client) connectStandard() error {
	tcp, err := c.dialServer()
	if err != nil {
		return err
	}
	if err = c.x224.Connect(x224.ProtocolRDP); err != nil {
		_ = tcp.Close()
		return err
	}
	if c.x224.SelectedProtocol != x224.ProtocolRDP {
		_ = tcp.Close()
		return fmt.Errorf("gordp: the server selected protocol 0x%x instead of standard RDP security", c.x224.SelectedProtocol)
	}
	c.conn = tcp
	return nil
}

// handshakeTLS runs the TLS handshake on tcp, closing it on failure.
func (c *Client) handshakeTLS(tcp net.Conn, legacy bool) (*tls.Conn, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // RDP hosts use self-signed certs; pinning is checked after the handshake.
		MinVersion:         tls.VersionTLS12,
		// Windows 11 aborts CredSSP over TLS 1.3 with an internal_error alert.
		MaxVersion: tls.VersionTLS12,
	}
	if legacy {
		cfg.MinVersion = tls.VersionTLS10
		cfg.CipherSuites = legacyCipherSuites()
	}
	tlsConn := tls.Client(tcp, cfg)
	if err := tlsConn.Handshake(); err != nil {
		_ = tcp.Close()
		if legacy {
			return nil, fmt.Errorf("gordp: tls handshake with TLS 1.0 to 1.2 and legacy cipher suites: %w", err)
		}
		return nil, fmt.Errorf("gordp: tls handshake: %w", err)
	}
	return tlsConn, nil
}

// legacyCipherSuites lists every TLS 1.0 to 1.2 cipher suite Go implements,
// including the RSA key exchange, 3DES and RC4 ones that it no longer offers
// by default and that Windows Server 2003 and 2008 servers depend on. Go
// orders them itself, so the secure ones stay preferred.
func legacyCipherSuites() []uint16 {
	var ids []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			if !slices.Contains(s.SupportedVersions, tls.VersionTLS13) {
				ids = append(ids, s.ID)
			}
		}
	}
	return ids
}

func (c *Client) dialServer() (net.Conn, error) {
	var tcp net.Conn
	var err error
	if c.dial != nil {
		tcp, err = c.dial("tcp", c.addr)
	} else {
		tcp, err = net.DialTimeout("tcp", c.addr, c.timeout)
	}
	if err != nil {
		return nil, fmt.Errorf("gordp: dial %s: %w", c.addr, err)
	}
	_ = tcp.SetDeadline(time.Now().Add(c.timeout))
	c.tpkt = tpkt.New(tcp)
	c.x224 = x224.New(c.tpkt)
	return tcp, nil
}

// exchangeKeys sends the client random under the server's RSA key and turns on
// Standard RDP Security for every PDU that follows (MS-RDPBCGR 5.3.4).
func (c *Client) exchangeKeys() error {
	server := c.mcs.Server
	if server.EncryptionMethod == 0 {
		return fmt.Errorf("gordp: the server selected no encryption method")
	}
	pub, err := sec.ParseServerCertificate(server.ServerCertificate)
	if err != nil {
		return fmt.Errorf("gordp: server certificate: %w", err)
	}
	c.fingerprint = sec.Fingerprint(pub)
	if err := c.checkFingerprint(c.fingerprint); err != nil {
		return err
	}

	clientRandom := make([]byte, 32)
	if _, err := rand.Read(clientRandom); err != nil {
		return err
	}
	encrypted := sec.RSAEncrypt(pub, clientRandom)
	size := len(encrypted) + 8
	body := []byte{byte(size), byte(size >> 8), byte(size >> 16), byte(size >> 24)}
	body = append(body, encrypted...)
	body = append(body, make([]byte, 8)...)
	if err := c.mcs.SendSec(server.IOChannelID, sec.FlagExchangePkt|sec.FlagLicenseEncrypt, false, body); err != nil {
		return fmt.Errorf("gordp: send security exchange: %w", err)
	}

	ctx, err := sec.NewClient(server.EncryptionMethod, clientRandom, server.ServerRandom)
	if err != nil {
		return err
	}
	c.mcs.Sec = ctx
	return nil
}

// StandardRDPSecurity reports whether the connection uses Standard RDP
// Security instead of TLS.
func (c *Client) StandardRDPSecurity() bool {
	return c.mcs != nil && c.mcs.Sec != nil
}
