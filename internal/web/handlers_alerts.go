package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// pastAlerts is how many problems that are over the page shows.
const pastAlerts = 50

type alertsPage struct {
	Open, Past []*store.Alert
	Channels   []*store.AlertChannel
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := &alertsPage{}
	var err error
	if d.Open, err = s.svc.Store.OpenAlerts(ctx); err == nil {
		if d.Past, err = s.svc.Store.PastAlerts(ctx, pastAlerts); err == nil {
			d.Channels, err = s.svc.Store.ListAlertChannels(ctx)
		}
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "alerts", &Page{Title: "nav.alerts", Active: "alerts", Data: d})
}

// channelForm is the form of a channel. The address of a webhook is never
// in it: it can be used by whoever knows it.
type channelForm struct {
	Channel *store.AlertChannel // nil: a new one
	In      core.ChannelInput
	Formats []string
	Kinds   []string
	// NoUpdates: nobody looks for new versions, so there are no messages
	// about them.
	NoUpdates bool
	// Secret is the signing secret, shown once.
	Secret string
}

// Webhook reports whether the channel is not an email address.
func (f *channelForm) Webhook() bool { return f.Channel != nil && f.Channel.Format != store.AlertEmail }

// Signed reports whether the messages of the channel are signed.
func (f *channelForm) Signed() bool { return f.Channel != nil && f.Channel.Secret != "" }

func (s *Server) channelPage(w http.ResponseWriter, r *http.Request, status int, f *channelForm, errs []string, flash string) {
	f.Formats, f.Kinds = core.AlertFormats, s.svc.AlertKinds()
	if up, err := s.svc.Update(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	} else if !up.On {
		f.NoUpdates = true
	}
	title := "alerts.edit"
	if f.Channel == nil {
		title = "alerts.new"
	}
	s.render(w, r, status, "alert_channel", &Page{Title: title, Active: "alerts", Data: f, Errors: errs, Flash: flash, FlashKind: "success"})
}

func (s *Server) handleChannelNew(w http.ResponseWriter, r *http.Request) {
	s.channelPage(w, r, http.StatusOK, &channelForm{In: core.ChannelInput{
		Format: store.AlertEmail, Language: getRC(r).lang, Kinds: s.svc.AlertKinds(), Enabled: true}}, nil, "")
}

// loadChannel returns the form of the channel in the path, or false after a
// 404.
func (s *Server) loadChannel(w http.ResponseWriter, r *http.Request) (*channelForm, bool) {
	c, err := s.svc.Store.GetAlertChannel(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil, false
	} else if err != nil {
		s.serverError(w, r, err)
		return nil, false
	}
	f := &channelForm{Channel: c}
	f.In = core.ChannelInput{Name: c.Name, Format: c.Format, Language: c.Language, Kinds: c.Kinds, Enabled: c.Enabled, Version: store.ChannelVersion(c)}
	if c.Format == store.AlertEmail {
		f.In.Target = c.Target
	}
	return f, true
}

func (s *Server) handleChannelEdit(w http.ResponseWriter, r *http.Request) {
	if f, ok := s.loadChannel(w, r); ok {
		s.channelPage(w, r, http.StatusOK, f, nil, "")
	}
}

func parseChannel(r *http.Request) core.ChannelInput {
	_ = r.ParseForm()
	return core.ChannelInput{
		Name: r.PostFormValue("name"), Format: r.PostFormValue("format"), Target: r.PostFormValue("target"),
		Language: r.PostFormValue("language"), Kinds: r.PostForm["kinds"],
		Enabled: r.PostFormValue("enabled") == "on", NewSecret: r.PostFormValue("new_secret") == "on",
		Version: r.PostFormValue("version"),
	}
}

func (s *Server) handleChannelCreate(w http.ResponseWriter, r *http.Request) {
	s.saveChannel(w, r, &channelForm{}, "/alerts/channels/new")
}

func (s *Server) handleChannelUpdate(w http.ResponseWriter, r *http.Request) {
	if f, ok := s.loadChannel(w, r); ok {
		s.saveChannel(w, r, f, "/alerts/channels/"+f.Channel.ID)
	}
}

// saveChannel creates or changes a channel. It decides where the server
// sends to by itself, so it needs a recent sign-in.
func (s *Server) saveChannel(w http.ResponseWriter, r *http.Request, f *channelForm, page string) {
	if !s.requireRecentAuth(w, r, page) {
		return
	}
	before := f.Channel
	f.In = parseChannel(r)
	c, secret, err := s.svc.SaveAlertChannel(r.Context(), before, f.In)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if errs := validationErrs(err); errs != nil {
		// What was typed is a secret for a webhook; it is not sent back.
		if before != nil && before.Format != store.AlertEmail || before == nil && f.In.Format != store.AlertEmail {
			f.In.Target = ""
		}
		s.channelPage(w, r, http.StatusUnprocessableEntity, f, errs, "")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	action := "alert.channel_updated"
	if before == nil {
		action = "alert.channel_created"
	}
	s.auditAll(r, action, c.Name, channelDiff(before, c))
	if secret == "" {
		redirect(w, r, "/alerts?flash=flash.channel_saved")
		return
	}
	f.Channel, f.Secret = c, secret
	f.In = core.ChannelInput{Name: c.Name, Format: c.Format, Language: c.Language, Kinds: c.Kinds, Enabled: c.Enabled, Version: store.ChannelVersion(c)}
	s.channelPage(w, r, http.StatusOK, f, nil, "flash.channel_saved")
}

// channelDest says where a channel sends to, without what makes the address
// of a webhook a secret.
func channelDest(c *store.AlertChannel) string {
	if c.Format == store.AlertEmail {
		return c.Target
	}
	return c.Host
}

// channelDiff describes how a channel was changed for the audit log, or a
// new one (before is nil).
func channelDiff(before, after *store.AlertChannel) *auditDetails {
	d := &auditDetails{}
	if before == nil {
		d.text("format=" + after.Format)
		d.text("to=" + channelDest(after))
		d.list("kinds", after.Kinds)
		d.text("language=" + after.Language)
		if !after.Enabled {
			d.text("off")
		}
		return d
	}
	change := func(label, a, b string) {
		if a != b {
			d.text(label + ": " + a + " -> " + b)
		}
	}
	change("name", auditText(before.Name), auditText(after.Name))
	switch a, b := channelDest(before), channelDest(after); {
	case a != b:
		change("to", a, b)
	case before.Target != after.Target:
		d.text("address changed")
	}
	if before.Secret != after.Secret {
		d.text("new signing secret")
	}
	d.change("kinds", before.Kinds, after.Kinds)
	change("language", before.Language, after.Language)
	if before.Enabled != after.Enabled {
		d.text(map[bool]string{true: "turned on", false: "turned off"}[after.Enabled])
	}
	return d
}

// handleChannelTest sends a test message to a channel as it is saved.
func (s *Server) handleChannelTest(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	if !s.mailSend.Allow("test:" + getRC(r).user.ID) {
		s.channelPage(w, r, http.StatusTooManyRequests, f, []string{"login.err_rate_limited"}, "")
		return
	}
	err := s.svc.TestAlertChannel(r.Context(), f.Channel)
	switch {
	case err == nil:
		s.audit(r, "alert.channel_tested", f.Channel.Name, "")
		s.channelPage(w, r, http.StatusOK, f, nil, "flash.test_message_sent")
	case errors.Is(err, core.ErrMailUnavailable):
		s.audit(r, "alert.channel_test_failed", f.Channel.Name, "email is not configured")
		s.channelPage(w, r, http.StatusBadGateway, f, []string{"settings.err_mail_not_configured"}, "")
	case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
		s.audit(r, "alert.channel_test_failed", f.Channel.Name, "aborted")
	default:
		s.audit(r, "alert.channel_test_failed", f.Channel.Name, err.Error())
		s.channelPage(w, r, http.StatusBadGateway, f, []string{s.i18n.T(getRC(r).lang, "alert.err_test", err.Error())}, "")
	}
}

func (s *Server) handleChannelDelete(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	if !s.requireRecentAuth(w, r, "/alerts/channels/"+f.Channel.ID) {
		return
	}
	if err := s.svc.Store.DeleteAlertChannel(r.Context(), f.Channel.ID); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "alert.channel_deleted", f.Channel.Name, "to="+channelDest(f.Channel))
	redirect(w, r, "/alerts?flash=flash.channel_deleted")
}
