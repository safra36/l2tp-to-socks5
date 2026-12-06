package ppp

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
)

// AuthNegotiator handles PPP authentication (PAP and CHAP/MS-CHAPv2).
type AuthNegotiator struct {
	username string
	password string
	debug    bool

	// chapAlgorithm selects the CHAP variant the peer negotiated via LCP
	// (0x05=MD5, 0x81=MS-CHAPv2); 0 defaults to MD5.
	chapAlgorithm uint8

	authenticated bool
}

// SetCHAPAlgorithm records the CHAP algorithm negotiated in LCP so the
// challenge handler picks MD5 or MS-CHAPv2.
func (a *AuthNegotiator) SetCHAPAlgorithm(algo uint8) {
	a.chapAlgorithm = algo
}

// NewAuthNegotiator creates a new PPP authenticator.
func NewAuthNegotiator(username, password string, debug bool) *AuthNegotiator {
	return &AuthNegotiator{
		username: username,
		password: password,
		debug:    debug,
	}
}

// HandleMessage processes an authentication message and returns a response.
func (a *AuthNegotiator) HandleMessage(protocol uint16, data []byte) ([]byte, error) {
	switch protocol {
	case ProtoCHAP:
		return a.handleCHAP(data)
	case ProtoPAP:
		return a.handlePAP(data)
	default:
		return nil, fmt.Errorf("unsupported auth protocol: 0x%04x", protocol)
	}
}

// IsAuthenticated returns true if authentication succeeded.
func (a *AuthNegotiator) IsAuthenticated() bool {
	return a.authenticated
}

// --- CHAP ---

func (a *AuthNegotiator) handleCHAP(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("CHAP message too short: %d", len(data))
	}

	code := data[0]
	id := data[1]
	// length := binary.BigEndian.Uint16(data[2:4])

	switch code {
	case CHAPCodeChallenge:
		if a.chapAlgorithm == CHAPAlgorithmMSCHAPv2 {
			return a.handleMSCHAPv2Challenge(id, data[4:])
		}
		return a.handleCHAPChallenge(id, data[4:])
	case CHAPCodeSuccess:
		a.authenticated = true
		if a.debug {
			log.Printf("[PPP/CHAP] authentication successful")
		}
		return nil, nil
	case CHAPCodeFailure:
		if a.debug {
			msg := ""
			if len(data) > 4 {
				msg = string(data[4:])
			}
			log.Printf("[PPP/CHAP] authentication failed: %s", msg)
		}
		return nil, fmt.Errorf("CHAP authentication failed")
	default:
		return nil, fmt.Errorf("unknown CHAP code: %d", code)
	}
}

func (a *AuthNegotiator) handleCHAPChallenge(id byte, challengeData []byte) ([]byte, error) {
	// Challenge format: value_size (1 byte) + challenge + name
	if len(challengeData) < 1 {
		return nil, fmt.Errorf("CHAP challenge too short")
	}

	valueSize := int(challengeData[0])
	if len(challengeData) < 1+valueSize {
		return nil, fmt.Errorf("CHAP challenge value truncated")
	}

	challenge := challengeData[1 : 1+valueSize]

	if a.debug {
		log.Printf("[PPP/CHAP] challenge id=%d size=%d", id, valueSize)
	}

	// Compute response: MD5(id | password | challenge)
	h := md5.New()
	h.Write([]byte{id})
	h.Write([]byte(a.password))
	h.Write(challenge)
	responseValue := h.Sum(nil)

	// Build response: value_size (1) + value (16) + name
	response := make([]byte, 1+len(responseValue)+len(a.username))
	response[0] = byte(len(responseValue))
	copy(response[1:], responseValue)
	copy(response[1+len(responseValue):], []byte(a.username))

	msg := make([]byte, 4+len(response))
	msg[0] = CHAPCodeResponse
	msg[1] = id
	binary.BigEndian.PutUint16(msg[2:4], uint16(4+len(response)))
	copy(msg[4:], response)

	if a.debug {
		log.Printf("[PPP/CHAP] sending response for user %q", a.username)
	}

	return EncodeFrame(ProtoCHAP, msg), nil
}

// handleMSCHAPv2Challenge answers an MS-CHAP-v2 Challenge (RFC 2759 §6).
// The challenge value is the 16-byte Authenticator Challenge; the response
// carries our random Peer Challenge and the 24-byte NT-Response.
func (a *AuthNegotiator) handleMSCHAPv2Challenge(id byte, challengeData []byte) ([]byte, error) {
	if len(challengeData) < 1 {
		return nil, fmt.Errorf("MS-CHAPv2 challenge too short")
	}
	valueSize := int(challengeData[0])
	if valueSize != 16 || len(challengeData) < 1+16 {
		return nil, fmt.Errorf("MS-CHAPv2 challenge value must be 16 bytes, got %d", valueSize)
	}

	var authenticatorChallenge, peerChallenge [16]byte
	copy(authenticatorChallenge[:], challengeData[1:17])
	if _, err := rand.Read(peerChallenge[:]); err != nil {
		return nil, fmt.Errorf("generating peer challenge: %w", err)
	}

	ntResponse := generateNTResponse(authenticatorChallenge, peerChallenge, a.username, a.password)

	// MS-CHAP2-Response value (49 bytes): Peer-Challenge(16) | Reserved(8) |
	// NT-Response(24) | Flags(1).
	const valueLen = 49
	value := make([]byte, valueLen)
	copy(value[0:16], peerChallenge[:])
	copy(value[24:48], ntResponse[:])
	value[48] = 0

	// CHAP Response packet: code | id | length(2) | value-size(1) | value | name.
	msg := make([]byte, 4+1+valueLen+len(a.username))
	msg[0] = CHAPCodeResponse
	msg[1] = id
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	msg[4] = valueLen
	copy(msg[5:], value)
	copy(msg[5+valueLen:], []byte(a.username))

	if a.debug {
		log.Printf("[PPP/MS-CHAPv2] responding to challenge id=%d user=%q", id, a.username)
	}

	return EncodeFrame(ProtoCHAP, msg), nil
}

// --- PAP ---

func (a *AuthNegotiator) handlePAP(data []byte) ([]byte, error) {
	// PAP is initiated by us, server responds with Ack or Nak
	if len(data) < 4 {
		return nil, fmt.Errorf("PAP message too short")
	}

	code := data[0]

	switch code {
	case PAPCodeAuthenticateAck:
		a.authenticated = true
		if a.debug {
			log.Printf("[PPP/PAP] authentication successful")
		}
		return nil, nil
	case PAPCodeAuthenticateNak:
		if a.debug {
			msg := ""
			if len(data) > 4 {
				msg = string(data[4:])
			}
			log.Printf("[PPP/PAP] authentication failed: %s", msg)
		}
		return nil, fmt.Errorf("PAP authentication failed")
	default:
		return nil, fmt.Errorf("unknown PAP code: %d", code)
	}
}

// BuildPAPRequest builds a PAP Authenticate-Request.
func (a *AuthNegotiator) BuildPAPRequest(id uint8) []byte {
	// Format: peer-id-length (1) + peer-id + passwd-length (1) + passwd
	body := make([]byte, 0, 2+len(a.username)+len(a.password))
	body = append(body, byte(len(a.username)))
	body = append(body, []byte(a.username)...)
	body = append(body, byte(len(a.password)))
	body = append(body, []byte(a.password)...)

	msg := make([]byte, 4+len(body))
	msg[0] = PAPCodeAuthenticateRequest
	msg[1] = id
	binary.BigEndian.PutUint16(msg[2:4], uint16(4+len(body)))
	copy(msg[4:], body)

	return EncodeFrame(ProtoPAP, msg)
}
