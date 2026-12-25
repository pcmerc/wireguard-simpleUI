package web

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
)

// backupsPerHour limits backup downloads per administrator: each one holds
// every secret of the server and costs a key derivation.
const backupsPerHour = 5

type backupData struct {
	Status   core.BackupStatus
	Interval string
	LastSize string
	MinLen   int
	MaxLen   int
}

// shortDuration writes d without the parts that are zero at its end.
func shortDuration(d time.Duration) string {
	s := d.String()
	if t, ok := strings.CutSuffix(s, "m0s"); ok {
		s = t + "m"
		if t, ok := strings.CutSuffix(s, "h0m"); ok {
			s = t + "h"
		}
	}
	return s
}

func (s *Server) backupPage(w http.ResponseWriter, r *http.Request, status int, errs []string) {
	st := s.svc.BackupStatus()
	d := backupData{Status: st, MinLen: backup.MinPassphrase, MaxLen: backup.MaxPassphrase}
	d.Interval = shortDuration(st.Interval)
	if st.Count > 0 {
		d.LastSize = core.FormatBytes(st.LastSize)
	}
	s.render(w, r, status, "backup", &Page{Title: "backup.title", Active: "backup", Data: d, Errors: errs})
}

func (s *Server) handleBackupPage(w http.ResponseWriter, r *http.Request) {
	s.backupPage(w, r, http.StatusOK, nil)
}

// handleBackupDownload sends an encrypted backup of the whole server.
func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	pass := r.PostFormValue("passphrase")
	if backup.CheckPassphrase(pass) != nil {
		s.backupPage(w, r, http.StatusUnprocessableEntity, []string{s.i18n.T(rc.lang, "backup.err_passphrase", backup.MinPassphrase, backup.MaxPassphrase)})
		return
	}
	if pass != r.PostFormValue("passphrase_confirm") {
		s.backupPage(w, r, http.StatusUnprocessableEntity, []string{"backup.err_mismatch"})
		return
	}
	// The backup holds every secret: require proof of the administrator's
	// password or second factor, or a recent sign-in for SSO-only accounts.
	if failed, handled := s.confirmChange(w, r, "/backup", "settings.err_reauth"); handled {
		return
	} else if failed != "" {
		s.auditUnconfirmed(r, "backup.download_failed", "", "re-authentication failed", failed)
		s.backupPage(w, r, http.StatusUnprocessableEntity, []string{failed})
		return
	}
	if !s.backupDL.Allow(rc.user.ID) {
		s.backupPage(w, r, http.StatusTooManyRequests, []string{"login.err_rate_limited"})
		return
	}
	c, err := core.MakeBackup(ctx, s.svc.Store, s.svc.Master, Version)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Encrypt fully before sending, so a failure is an error page rather
	// than a truncated file.
	var buf bytes.Buffer
	if err := backup.Encrypt(&buf, c, pass); err != nil {
		s.serverError(w, r, err)
		return
	}
	name := backup.FileName(time.Now())
	if !s.auditSecret(w, r, "backup.downloaded", name, c.OmittedNote()) {
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
