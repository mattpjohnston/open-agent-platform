package pairclient

import (
	"slices"
	"sync"
	"time"
)

// RouteKind orders candidate transport routes from highest preference (lowest integer) to fallback.
// Priority: UnixSocket -> Tailscale/LAN -> DirectUDP -> PairRelay (pair://) -> Fallback.
type RouteKind uint8

const (
	RouteUnixSocket RouteKind = iota
	RouteTailscale
	RouteLanDirect
	RouteDirectUDP
	RoutePairRelay
	RouteFallback
)

// String returns the canonical route class identifier.
func (r RouteKind) String() string {
	switch r {
	case RouteUnixSocket:
		return "unix_socket"
	case RouteTailscale:
		return "tailscale"
	case RouteLanDirect:
		return "lan_direct"
	case RouteDirectUDP:
		return "direct_udp"
	case RoutePairRelay:
		return "pair_relay"
	case RouteFallback:
		return "fallback"
	default:
		return "unknown"
	}
}

// IsBetterThan reports whether r is strictly preferable to other for make-before-break upgrades.
func (r RouteKind) IsBetterThan(other RouteKind) bool {
	return r < other
}

// StreamCursor preserves contiguous event replay progress across route switches and reconnects.
type StreamCursor struct {
	Seq        uint64 `json:"seq"`
	EventLogID string `json:"event_log_id"`
}

// SupervisorConfig configures the T3-style single connection supervisor.
type SupervisorConfig struct {
	AlwaysOn             bool
	CandidateRoutes      []RouteKind
	UpgradeProbeInterval time.Duration
}

// DefaultSupervisorConfig returns laptop-aware defaults: idle until started,
// preferring tailnet/LAN -> pair:// -> fallback.
func DefaultSupervisorConfig() SupervisorConfig {
	return SupervisorConfig{
		AlwaysOn: false,
		CandidateRoutes: []RouteKind{
			RouteTailscale,
			RouteLanDirect,
			RouteDirectUDP,
			RoutePairRelay,
			RouteFallback,
		},
		UpgradeProbeInterval: 15 * time.Second,
	}
}

// SupervisorState describes the current lifecycle phase of Supervisor.
type SupervisorState uint8

const (
	StateIdle SupervisorState = iota
	StateProbing
	StateConnected
	StateReconnecting
	StateSuspended
)

// SupervisorEventKind identifies an input transition fed to Supervisor.Step.
type SupervisorEventKind uint8

const (
	EventStart SupervisorEventKind = iota
	EventStop
	EventNetworkChanged
	EventSystemSuspend
	EventSystemWake
	EventProbeResult
	EventConnected
	EventConnectionLost
	EventStandbyReady
	EventStandbyFailed
	EventTick
	EventFrameReceived
)

// SupervisorEvent is a deterministic state-machine input event.
type SupervisorEvent struct {
	Kind       SupervisorEventKind
	Now        time.Time
	Route      RouteKind
	Reachable  bool
	Seq        uint64
	EventLogID string
}

// SupervisorActionKind identifies a runtime side-effect emitted by Supervisor.Step.
type SupervisorActionKind uint8

const (
	ActionProbeRoutes SupervisorActionKind = iota
	ActionConnect
	ActionEstablishStandby
	ActionPromoteStandby
	ActionDisconnect
	ActionCursorLogRotated
)

// SupervisorAction represents one concrete runtime action emitted by Supervisor.Step.
type SupervisorAction struct {
	Kind               SupervisorActionKind
	Routes             []RouteKind
	Route              RouteKind
	FromRoute          RouteKind
	Cursor             StreamCursor
	PreviousEventLogID string
	NewEventLogID      string
}

// Supervisor is a deterministic T3-style single connection supervisor managing:
//   - Route priority (tailnet/LAN -> pair:// -> fallback) with last-working-route-first reconnection
//   - Probe-before-reconnect on wake, network change, and disconnect
//   - Make-before-break route upgrades (keeping active traffic intact if standby fails)
//   - (seq, eventLogId) replay cursor preservation and log rotation detection
type Supervisor struct {
	mu                 sync.Mutex
	cfg                SupervisorConfig
	state              SupervisorState
	consumerActive     bool
	activeRoute        RouteKind
	hasActiveRoute     bool
	standbyRoute       RouteKind
	hasStandbyRoute    bool
	lastWorkingRoute   RouteKind
	hasLastWorking     bool
	cursor             StreamCursor
	lastUpgradeProbeAt time.Time
	hasUpgradeProbeAt  bool
}

// NewSupervisor initializes a Supervisor in StateIdle.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	if len(cfg.CandidateRoutes) == 0 {
		cfg.CandidateRoutes = DefaultSupervisorConfig().CandidateRoutes
	}
	if cfg.UpgradeProbeInterval <= 0 {
		cfg.UpgradeProbeInterval = 15 * time.Second
	}
	return &Supervisor{
		cfg:   cfg,
		state: StateIdle,
	}
}

// State returns the supervisor's current lifecycle state.
func (s *Supervisor) State() SupervisorState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// ActiveRoute returns the active route and true when currently connected.
func (s *Supervisor) ActiveRoute() (RouteKind, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeRoute, s.hasActiveRoute
}

// StandbyRoute returns the in-progress make-before-break standby route, if any.
func (s *Supervisor) StandbyRoute() (RouteKind, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.standbyRoute, s.hasStandbyRoute
}

// Cursor returns the current (seq, eventLogId) replay cursor.
func (s *Supervisor) Cursor() StreamCursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursor
}

// OrderedProbeRoutes returns candidate routes with the last-working route first,
// followed by remaining routes sorted by native preference order.
func (s *Supervisor) OrderedProbeRoutes() []RouteKind {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.orderedProbeRoutesLocked()
}

func (s *Supervisor) orderedProbeRoutesLocked() []RouteKind {
	ordered := make([]RouteKind, 0, len(s.cfg.CandidateRoutes))
	if s.hasLastWorking && slices.Contains(s.cfg.CandidateRoutes, s.lastWorkingRoute) {
		ordered = append(ordered, s.lastWorkingRoute)
	}
	rest := make([]RouteKind, 0, len(s.cfg.CandidateRoutes))
	for _, r := range s.cfg.CandidateRoutes {
		if !slices.Contains(ordered, r) && !slices.Contains(rest, r) {
			rest = append(rest, r)
		}
	}
	slices.Sort(rest)
	return append(ordered, rest...)
}

func (s *Supervisor) betterRoutesThan(active RouteKind) []RouteKind {
	var better []RouteKind
	for _, r := range s.cfg.CandidateRoutes {
		if r.IsBetterThan(active) && !slices.Contains(better, r) {
			better = append(better, r)
		}
	}
	slices.Sort(better)
	return better
}

func (s *Supervisor) wantsConnection() bool {
	return s.consumerActive || s.cfg.AlwaysOn
}

// Step advances the supervisor by one event and returns ordered runtime actions.
func (s *Supervisor) Step(ev SupervisorEvent) []SupervisorAction {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch ev.Kind {
	case EventStart:
		return s.handleStart()
	case EventStop:
		return s.handleStop()
	case EventSystemSuspend:
		return s.handleSuspend()
	case EventSystemWake:
		return s.handleWake(ev.Now)
	case EventNetworkChanged:
		return s.handleNetworkChanged(ev.Now)
	case EventProbeResult:
		return s.handleProbeResult(ev.Route, ev.Reachable)
	case EventConnected:
		return s.handleConnected(ev.Route, ev.Now)
	case EventConnectionLost:
		return s.handleConnectionLost()
	case EventStandbyReady:
		return s.handleStandbyReady(ev.Route)
	case EventStandbyFailed:
		return s.handleStandbyFailed(ev.Route)
	case EventTick:
		return s.handleTick(ev.Now)
	case EventFrameReceived:
		return s.handleFrameReceived(ev.Seq, ev.EventLogID)
	default:
		return nil
	}
}

func (s *Supervisor) handleStart() []SupervisorAction {
	s.consumerActive = true
	if s.state != StateIdle {
		return nil
	}
	routes := s.orderedProbeRoutesLocked()
	if len(routes) == 0 {
		return nil
	}
	s.state = StateProbing
	return []SupervisorAction{{Kind: ActionProbeRoutes, Routes: routes}}
}

func (s *Supervisor) handleStop() []SupervisorAction {
	s.consumerActive = false
	if s.cfg.AlwaysOn || s.state == StateIdle {
		return nil
	}
	s.state = StateIdle
	s.hasActiveRoute = false
	s.hasStandbyRoute = false
	return []SupervisorAction{{Kind: ActionDisconnect}}
}

func (s *Supervisor) handleSuspend() []SupervisorAction {
	wasActive := s.state == StateConnected || s.state == StateProbing || s.state == StateReconnecting
	s.state = StateSuspended
	s.hasActiveRoute = false
	s.hasStandbyRoute = false
	if wasActive {
		return []SupervisorAction{{Kind: ActionDisconnect}}
	}
	return nil
}

func (s *Supervisor) handleWake(now time.Time) []SupervisorAction {
	if s.state != StateSuspended {
		return nil
	}
	if !s.wantsConnection() {
		s.state = StateIdle
		return nil
	}
	s.lastUpgradeProbeAt = now
	s.hasUpgradeProbeAt = true
	routes := s.orderedProbeRoutesLocked()
	if len(routes) == 0 {
		s.state = StateIdle
		return nil
	}
	s.state = StateProbing
	return []SupervisorAction{{Kind: ActionProbeRoutes, Routes: routes}}
}

func (s *Supervisor) handleNetworkChanged(now time.Time) []SupervisorAction {
	switch s.state {
	case StateIdle, StateSuspended:
		return nil
	case StateConnected:
		s.lastUpgradeProbeAt = now
		s.hasUpgradeProbeAt = true
		routes := s.betterRoutesThan(s.activeRoute)
		if !slices.Contains(routes, s.activeRoute) {
			routes = append(routes, s.activeRoute)
		}
		return []SupervisorAction{{Kind: ActionProbeRoutes, Routes: routes}}
	case StateProbing, StateReconnecting:
		routes := s.orderedProbeRoutesLocked()
		if len(routes) == 0 {
			return nil
		}
		s.state = StateProbing
		return []SupervisorAction{{Kind: ActionProbeRoutes, Routes: routes}}
	default:
		return nil
	}
}

func (s *Supervisor) handleProbeResult(route RouteKind, reachable bool) []SupervisorAction {
	if !reachable {
		return nil
	}
	switch s.state {
	case StateProbing, StateReconnecting:
		return []SupervisorAction{{
			Kind:   ActionConnect,
			Route:  route,
			Cursor: s.cursor,
		}}
	case StateConnected:
		if s.hasActiveRoute && route.IsBetterThan(s.activeRoute) && !s.hasStandbyRoute {
			s.standbyRoute = route
			s.hasStandbyRoute = true
			return []SupervisorAction{{
				Kind:   ActionEstablishStandby,
				Route:  route,
				Cursor: s.cursor,
			}}
		}
		return nil
	case StateIdle, StateSuspended:
		return nil
	default:
		return nil
	}
}

func (s *Supervisor) handleConnected(route RouteKind, now time.Time) []SupervisorAction {
	if s.state == StateSuspended || !s.wantsConnection() {
		return []SupervisorAction{{Kind: ActionDisconnect}}
	}
	s.lastWorkingRoute = route
	s.hasLastWorking = true
	s.activeRoute = route
	s.hasActiveRoute = true
	s.hasStandbyRoute = false
	s.lastUpgradeProbeAt = now
	s.hasUpgradeProbeAt = true
	s.state = StateConnected
	return nil
}

func (s *Supervisor) handleConnectionLost() []SupervisorAction {
	s.hasActiveRoute = false
	s.hasStandbyRoute = false
	if s.state == StateSuspended || !s.wantsConnection() {
		if !s.wantsConnection() {
			s.state = StateIdle
		}
		return nil
	}
	s.state = StateReconnecting
	routes := s.orderedProbeRoutesLocked()
	if len(routes) == 0 {
		return nil
	}
	return []SupervisorAction{{Kind: ActionProbeRoutes, Routes: routes}}
}

func (s *Supervisor) handleStandbyReady(route RouteKind) []SupervisorAction {
	if s.state != StateConnected || !s.hasActiveRoute || !s.hasStandbyRoute || s.standbyRoute != route {
		return nil
	}
	prev := s.activeRoute
	s.activeRoute = route
	s.lastWorkingRoute = route
	s.hasLastWorking = true
	s.hasStandbyRoute = false
	return []SupervisorAction{{
		Kind:      ActionPromoteStandby,
		FromRoute: prev,
		Route:     route,
	}}
}

func (s *Supervisor) handleStandbyFailed(route RouteKind) []SupervisorAction {
	if s.state == StateConnected && s.hasStandbyRoute && s.standbyRoute == route {
		s.hasStandbyRoute = false
	}
	return nil
}

func (s *Supervisor) handleTick(now time.Time) []SupervisorAction {
	if s.state != StateConnected || !s.hasActiveRoute || s.hasStandbyRoute {
		return nil
	}
	better := s.betterRoutesThan(s.activeRoute)
	if len(better) == 0 {
		return nil
	}
	if !s.hasUpgradeProbeAt || now.Sub(s.lastUpgradeProbeAt) >= s.cfg.UpgradeProbeInterval {
		s.lastUpgradeProbeAt = now
		s.hasUpgradeProbeAt = true
		return []SupervisorAction{{Kind: ActionProbeRoutes, Routes: better}}
	}
	return nil
}

func (s *Supervisor) handleFrameReceived(seq uint64, eventLogID string) []SupervisorAction {
	if s.cursor.EventLogID == "" {
		s.cursor.EventLogID = eventLogID
		s.cursor.Seq = seq
		return nil
	}
	if s.cursor.EventLogID != eventLogID {
		prev := s.cursor.EventLogID
		s.cursor.EventLogID = eventLogID
		s.cursor.Seq = seq
		return []SupervisorAction{{
			Kind:               ActionCursorLogRotated,
			PreviousEventLogID: prev,
			NewEventLogID:      eventLogID,
		}}
	}
	if seq > s.cursor.Seq {
		s.cursor.Seq = seq
	}
	return nil
}
