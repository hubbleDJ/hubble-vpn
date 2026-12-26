// Package core manages independent VPN sessions and routes application flows.
// It never changes the host network, starts a system service or reads credentials.
package core

import (
	"context"
	"errors"
	"net"
	"time"
)

// General is the final direct route. It has no tunnel.
const General = "general"

var (
	ErrClosed      = errors.New("core closed")
	ErrCleanup     = errors.New("session cleanup failed")
	ErrUnknown     = errors.New("unknown profile")
	ErrBusy        = errors.New("connection attempt in progress")
	ErrNoServers   = errors.New("no reachable servers")
	ErrOpen        = errors.New("could not open a session")
	ErrTLS         = errors.New("control TLS handshake failed")
	ErrLatency     = errors.New("session latency exceeded threshold during setup")
	ErrAccess      = errors.New("session did not pass profile access checks")
	ErrHostKey     = errors.New("SSH host key mismatch")
	ErrSSH         = errors.New("SSH handshake failed")
	ErrAuth        = errors.New("credentials or a new one-time code required")
	ErrLost        = errors.New("session lost")
	ErrBlocked     = errors.New("traffic blocked by rule")
	ErrNoDirect    = errors.New("direct transport not configured")
	ErrDestination = errors.New("invalid destination")
	ErrProtocol    = errors.New("unsupported protocol")
	ErrNetwork     = errors.New("unsupported network")
	ErrUnmeasured  = errors.New("transport requires opening without a latency probe")
	ErrEngine      = errors.New("engine unavailable or exited during startup")
	ErrBinding     = errors.New("tunnel interface or scoped route unavailable")
	ErrConfig      = errors.New("invalid or unsupported configuration")
)

// Profiles are ordered from highest to lowest priority. General is implicit.
// Zero limits select defaults. Rules and nodes are copied on construction.
type Config struct {
	// BlockOnFailure keeps traffic for a pending or failed tunnel off Direct.
	// Explicitly disconnected profiles still pass matching requests on.
	BlockOnFailure bool
	IPMode         string // "", auto, ipv4, ipv6
	Profiles       []Profile
	Block          []Rule // final block rules of General
	MaxLatency     time.Duration
	ProbeTimeout   time.Duration
	// RankTimeout bounds a full pool scan, leaving time to open a measured
	// candidate before the caller's deadline. Zero scans every eligible node.
	RankTimeout    time.Duration
	OpenTimeout    time.Duration
	ParallelProbes int
}

type Profile struct {
	ProtocolPolicy string `json:"protocolPolicy,omitempty"`
	ID             string
	AutoConnect    bool
	Rules          []Rule
	Nodes          []Node
}

// Node describes one candidate. ID is unique within a profile. Drivers can
// resolve sensitive material from their own store using ProfileID and Node.ID.
// Address, if used, is a public endpoint, never a subscription or credential.
type Node struct {
	Family, Transport     string
	Group                 int
	Excluded              bool
	ID, Protocol, Address string
	Priority              int
	Disabled, Archive     bool
	// SharedProbe opts in only when the driver resolves the same ID across
	// profiles to identical credentials, network and probe destination.
	SharedProbe bool
}

// Attempt is unique within a Core. Opening a replacement may overlap an
// older session, so drivers must scope all resources to this identity.
type Target struct {
	ProfileID string
	Attempt   uint64
	Node      Node
}

type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// An optional measurement of the actual connection, which may differ from
// a previous probe through a separate transport.
type MeasuredSession interface {
	Session
	OpeningLatency() time.Duration
}

// SessionCheck runs against the actual candidate before publishing any route.
// The dialer is valid only for the duration of the check.
type SessionCheck func(context.Context, Dialer) bool

// CandidateChecks opts a profile with independent transports into parallel
// setup. Verify may run concurrently for different nodes. Rejected receives
// only sanitized errors, serially (in completion order for FirstReady).
// Neither callback publishes a route. Interactive authentication stays serial.
type CandidateChecks struct {
	// Preference is evaluated only after Verify succeeds. Missing optional
	// services cannot disqualify the sole working exit.
	Preference    func(Node) int
	MaxPreference int
	Verify        func(context.Context, Node, Dialer) bool
	Rejected      func(Node, error)
}

// SelectionProgress contains no endpoints, credential material or driver messages.
type SelectionProgress struct {
	Stage          string
	Checked, Total int
	Reason         string
}

// Selection describes a single connection attempt. SavedNode is a fast-start
// hint. Without a hint, FirstReady starts with the highest priority group.
type Selection struct {
	// FirstReady is for independent proxy sessions with per-profile checks.
	FirstReady bool
	Progress   func(SelectionProgress)
	SavedNode  string
	Reconnect  bool
	// RetryFailed requires a failed profile under the same lock that starts
	// selection. A scheduled retry must never undo a manual disconnect.
	RetryFailed bool
	Check       SessionCheck // serial check, mutually exclusive with Candidates.Verify
	Candidates  CandidateChecks
}

// Driver is shared by all profiles of a protocol. Implementations must be
// concurrency safe, honor ctx and never use a probe to consume an OTP.
// Open's context bounds setup only. The returned session lives until Close.
// Return ErrAuth on authentication failure to stop retries for this profile.
type Driver interface {
	Probe(ctx context.Context, target Target) (time.Duration, error)
	Open(ctx context.Context, target Target) (Session, error)
}

// Session represents a single egress. Close releases only its own resources,
// including any platform routes. It must be safe concurrently with DialContext.
// Done closes on unexpected termination and may be nil for a stateless proxy.
type Session interface {
	Dialer
	Done() <-chan struct{}
	Close() error
}

type State string

const (
	Idle         State = "idle"
	Connecting   State = "connecting"
	Connected    State = "connected"
	Reconnecting State = "reconnecting"
	Failed       State = "failed"
)

// Status deliberately omits endpoints, credentials and raw driver errors.
// During a reconnect it continues to describe the current working session.
type Status struct {
	ProfileID        string
	State            State
	SessionID        uint64
	NodeID, Protocol string
	Archive          bool
	Latency          time.Duration
	Measured         bool
	ConnectedAt      time.Time
	FirstReady       bool `json:",omitempty"`
	Received, Sent   uint64
	LastError        string
	AccessRejected   int               `json:",omitempty"`
	Progress         SelectionProgress `json:",omitzero"`
}
