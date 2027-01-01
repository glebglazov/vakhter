package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/glebglazov/vakhter/internal/apns"
	"github.com/glebglazov/vakhter/internal/approval"
	"github.com/glebglazov/vakhter/internal/audit"
	"github.com/glebglazov/vakhter/internal/roster"
)

// Notices to the vakhter apps go through Apple, and Apple can read them. So
// this gateway writes their words itself, from a kind, names of gateways and
// numbers. What a request is about travels beside them, encrypted by the gateway
// that asks for the one app that shows it.

// appKind is what a notice tells an app.
type appKind string

const (
	requestWaits   appKind = "request"
	requestClosed  appKind = "closed"
	policyVersion  appKind = "policy"
	secretsMissing appKind = "secrets"
	sourceQuiet    appKind = "source"
	secretsChanged appKind = "changed"
	wrongCodesCame appKind = "codes"
)

// appNotice is all that the hub gets for the apps, with the name of the gateway
// that sends it and the nonce of the request.
type appNotice struct {
	Kind    appKind `json:"kind"`
	Count   int     `json:"count,omitempty"`   // of the secrets that are not loaded, or that were replaced
	Source  string  `json:"source,omitempty"`  // the gateway that sends the secrets, or the wrong codes
	Version uint64  `json:"version,omitempty"` // of the policy
	// Sealed are the words of a request, for each app by its read key. Neither
	// the hub nor Apple can open them.
	Sealed map[approval.KeyID][]byte `json:"sealed,omitempty"`
}

var gatewayName = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// check refuses a notice of another gateway that could carry other words.
func (a appNotice) check() error {
	switch a.Kind {
	case requestWaits, requestClosed, policyVersion, secretsMissing, sourceQuiet, secretsChanged, wrongCodesCame:
	default:
		return errors.New("of a kind that this gateway does not know")
	}
	if a.Source != "" && !gatewayName.MatchString(a.Source) {
		return errors.New("with a source that is not a gateway name")
	}
	for _, words := range a.Sealed {
		if len(words) > approval.MaxNoticeWords {
			return errors.New("with words that are too long for Apple")
		}
	}
	return nil
}

func (a appNotice) words(from string) string {
	switch a.Kind {
	case requestWaits:
		return "A request waits for you."
	case requestClosed:
		return "The request is closed."
	case policyVersion:
		return fmt.Sprintf("Policy version %d is approved.", a.Version)
	case sourceQuiet:
		if a.Source == "" {
			return "It waits for its secrets, and no lead gateway sends them."
		}
		return fmt.Sprintf("It waits for its secrets, and %s does not answer.", a.Source)
	case secretsChanged:
		return replacedWords(a.Count, a.Source) + "."
	case wrongCodesCame:
		return wrongCodesWords(a.Source) + "."
	}
	words := fmt.Sprintf("%d secrets are not loaded.", a.Count)
	if a.Count == 1 {
		words = "1 secret is not loaded."
	}
	if a.Source != "" {
		words += fmt.Sprintf(" It asked %s for them.", a.Source)
	}
	return words
}

// applePayload is the JSON that iOS and the app read.
type applePayload struct {
	APS struct {
		Alert struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		} `json:"alert"`
		Sound  string `json:"sound,omitempty"`
		Level  string `json:"interruption-level,omitempty"`
		Thread string `json:"thread-id"`
		Wake   int    `json:"content-available,omitempty"`
		// Mutable makes iOS start the extension of the app, which puts the Words
		// in place of the Alert, and takes away the notices of closed requests.
		Mutable int `json:"mutable-content,omitempty"`
	} `json:"aps"`
	Gateway string  `json:"gateway"`
	Kind    appKind `json:"kind"`
	Request string  `json:"request,omitempty"` // the nonce
	Words   []byte  `json:"words,omitempty"`   // sealed for the app that gets it
}

// payload is the notice of the gateway from for one app. The notice that a request is
// closed takes the place of the one that it waits, with no sound and no light.
// It also wakes the app, which then takes it away. iOS does not always let it, so
// the extension takes away the older ones, and at most one stays.
func (a appNotice) payload(from, op string, to approval.KeyID) []byte {
	p := applePayload{Gateway: from, Kind: a.Kind, Request: op}
	p.APS.Alert.Title, p.APS.Alert.Body, p.APS.Thread = from, a.words(from), from
	if a.Kind == requestClosed {
		p.APS.Level, p.APS.Wake, p.APS.Mutable = "passive", 1, 1
	} else {
		p.APS.Sound = "default"
	}
	if p.Words = a.Sealed[to]; p.Words != nil {
		p.APS.Mutable = 1
	}
	b, _ := json.Marshal(p)
	return b
}

// apple is the Apple side of the notices: the push key of the owner's team,
// and the push address of each app. A nil one is off, for a gateway with no
// approval page.
type apple struct {
	dir    string
	client *http.Client
	now    func() time.Time
	logf   func(string, ...any)

	mu     sync.Mutex
	sender *apns.Sender // nil: no key
	list   []appleApp
	last   *HubAnswer
	// turn holds, by nonce, the end of the last send, so that a close does
	// not overtake its notice.
	turn map[string]chan struct{}
}

// appleApp is where one app gets its notices.
type appleApp struct {
	App     approval.KeyID `json:"app"` // its read key
	Address apns.Address   `json:"address"`
}

const (
	appleKeyFile  = "apple-push-key.json"
	appleAppsFile = "apple-push-apps.json"
)

func newApple(cfg Config, logf func(string, ...any)) (*apple, error) {
	if cfg.Party.Origin == "" {
		return nil, nil
	}
	a := &apple{dir: cfg.State, client: cfg.AppleClient, now: cfg.Now, logf: logf, turn: map[string]chan struct{}{}}
	if a.client == nil {
		a.client = &http.Client{Timeout: noticeSendWait}
	}
	var key apns.Key
	switch found, err := a.read(appleKeyFile, &key); {
	case err != nil:
		return nil, err
	case found:
		if err := key.Check(); err != nil {
			return nil, fmt.Errorf("%s: %w", appleKeyFile, err)
		}
		a.sender = a.senderOf(key)
	}
	_, err := a.read(appleAppsFile, &a.list)
	return a, err
}

func (a *apple) senderOf(k apns.Key) *apns.Sender {
	return &apns.Sender{Key: k, Client: a.client, Now: a.now}
}

func (a *apple) read(name string, v any) (bool, error) {
	data, err := os.ReadFile(filepath.Join(a.dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, fmt.Errorf("%s does not hold what this gateway wrote", name) // the error could quote the key
	}
	return true, nil
}

func (a *apple) write(name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	path := filepath.Join(a.dir, name)
	if err := os.WriteFile(path+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// ready says whether this gateway can send notices through Apple.
func (a *apple) ready() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sender != nil
}

func (a *apple) setKey(k apns.Key) error {
	if a == nil {
		return errors.New("notices are off: the approval page does not run")
	}
	if err := k.Check(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.write(appleKeyFile, k); err != nil {
		return err
	}
	a.sender, a.last = a.senderOf(k), nil
	return nil
}

// take keeps the address of an app. It says whether that is a change, for the
// app sends it again at each start.
func (a *apple) take(now roster.Roster, by approval.KeyID, to apns.Address) (bool, error) {
	if !a.ready() {
		return false, errors.New("this gateway sends no notices through Apple")
	}
	if err := to.Check(); err != nil {
		return false, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	next := appleApp{by, to}
	if slices.Contains(a.list, next) {
		return false, nil
	}
	return true, a.keep(append(slices.DeleteFunc(slices.Clone(a.list), func(o appleApp) bool {
		_, listed := now.Reader(o.App)
		return !listed || o.App == by || o.Address.Token == to.Token
	}), next))
}

// keep writes the apps. The caller holds mu.
func (a *apple) keep(apps []appleApp) error {
	if err := a.write(appleAppsFile, apps); err != nil {
		return err
	}
	a.list = apps
	return nil
}

func (a *apple) forget(gone appleApp) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keep(slices.DeleteFunc(slices.Clone(a.list), func(o appleApp) bool { return o == gone }))
}

// apps are the ones that get a notice now: an app that the owner took off the
// roster gets none.
func (a *apple) apps(now roster.Roster) []appleApp {
	if !a.ready() {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(a.list), func(o appleApp) bool {
		_, listed := now.Reader(o.App)
		return !listed
	})
}

func (a *apple) status(now roster.Roster) *AppleStatus {
	if !a.ready() {
		return nil
	}
	var names []string
	for _, app := range a.apps(now) {
		who, _ := now.Reader(app.App)
		names = append(names, who.Name)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return &AppleStatus{KeyID: a.sender.Key.ID, Apps: names, Last: a.last}
}

// send gives a notice of the gateway from to each app. It returns at once, and
// an error only goes to the log and the status.
func (a *apple) send(now roster.Roster, from, op string, n appNotice, ttl time.Duration) {
	apps := a.apps(now)
	if len(apps) == 0 {
		return
	}
	until := a.now().Add(ttl)
	a.mu.Lock()
	sender, before, done := a.sender, a.turn[op], make(chan struct{})
	if op != "" {
		a.turn[op] = done
	}
	a.mu.Unlock()
	go func() {
		if before != nil {
			<-before
		}
		var all sync.WaitGroup
		for _, app := range apps {
			all.Add(1)
			go func() {
				defer all.Done()
				a.sendOne(sender, app, apns.Push{Payload: n.payload(from, op, app.App), Collapse: op, Until: until})
			}()
		}
		all.Wait()
		a.mu.Lock()
		if a.turn[op] == done {
			delete(a.turn, op)
		}
		a.mu.Unlock()
		close(done)
	}()
}

func (a *apple) sendOne(sender *apns.Sender, app appleApp, push apns.Push) {
	ctx, cancel := context.WithTimeout(context.Background(), noticeSendWait)
	defer cancel()
	err := sender.Send(ctx, app.Address, push)
	if errors.Is(err, apns.ErrGone) {
		err = a.forget(app)
	}
	answer := HubAnswer{Time: a.now(), OK: err == nil}
	if err != nil {
		answer.Error = err.Error()
		a.logf("notices: an app did not get its notice: %v", err)
	}
	a.mu.Lock()
	a.last = &answer
	a.mu.Unlock()
}

// takePushAddress keeps where the app from gets its notices.
func (s *Server) takePushAddress(from roster.Approver, by approval.KeyID, body json.RawMessage) error {
	var to apns.Address
	err := approval.Decode(body, &to)
	if err == nil {
		err = s.mayKeep()
	}
	changed := false
	if err == nil {
		changed, err = s.apple.take(s.rosterNow(), by, to)
	}
	entry := audit.Entry{Time: s.cfg.Now(), Op: "app.push", Outcome: audit.Done, Reason: from.Name + " gets notices through Apple"}
	if err != nil {
		entry.Outcome, entry.Reason = audit.Refused, err.Error()+" (from "+from.Name+")"
	}
	if changed || err != nil {
		s.cfg.Audit.Write(entry)
	}
	return err
}

// prepareNoticesKey keeps the Apple push key. It is root's: this key can send
// words of its own to each app of the team.
func prepareNoticesKey(s *Server, _ Peer, args json.RawMessage) (prepared, error) {
	k, err := decode[apns.Key](args)
	if err != nil {
		return prepared{}, err
	}
	return immediate(func(c *call) (any, error) {
		if err := s.apple.setKey(k); err != nil {
			return nil, err
		}
		c.entry.Reason = "key " + k.ID
		return s.apple.status(s.rosterNow()), nil
	})
}
