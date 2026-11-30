// Package sourcewatch tells whether the documents the report relies on have
// changed since somebody last verified them. It only reports: reference hashes,
// quotes and catalog.SourcesCheckedAt change in a commit, after a person has
// read what changed. It performs no network access itself; the caller supplies
// the Getter.
package sourcewatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
)

// Modes of a Source.
const (
	ModeBytes  = "bytes"  // the file must be identical
	ModeText   = "text"   // a web page: only its visible text must be identical
	ModeManual = "manual" // a program cannot fetch it: somebody has to look
)

// Source is one document.
type Source struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256,omitempty"`
	// RFC is the number when the document is an RFC text.
	RFC int `json:"rfc,omitempty"`
	// Why says why a manual source cannot be fetched.
	Why string `json:"why,omitempty"`
}

// RFC is what the RFC Editor said about a standard when it was last verified.
type RFC struct {
	Number      int      `json:"number"`
	ObsoletedBy []string `json:"obsoleted_by,omitempty"`
	UpdatedBy   []string `json:"updated_by,omitempty"`
}

// List is everything that is watched.
type List struct {
	Sources []Source `json:"sources"`
	RFCs    []RFC    `json:"rfcs"`
}

//go:embed sources.json
var embedded []byte

// Default returns the list built into the program (see tools/gensources).
func Default() (List, error) {
	var l List
	if err := json.Unmarshal(embedded, &l); err != nil {
		return List{}, fmt.Errorf("sourcewatch: embedded list: %w", err)
	}
	return l, nil
}

// Getter fetches one URL.
type Getter func(ctx context.Context, url string) ([]byte, error)

// Failure is something that could not be checked.
type Failure struct{ Name, Reason string }

// RFCNews lists relations that did not exist at the last verification.
type RFCNews struct {
	Number                 int
	ObsoletedBy, UpdatedBy []string
}

// MissingQuote is a phrase the report quotes that a changed RFC no longer has.
type MissingQuote struct {
	RFC   int
	Quote string
}

// Report is the outcome of one check.
type Report struct {
	Unchanged, Changed []string
	Failed             []Failure
	Manual             []string
	RFCNews            []RFCNews
	MissingQuotes      []MissingQuote
}

var (
	dropped  = regexp.MustCompile(`(?is)<(script|style|noscript|svg)\b.*?</(script|style|noscript|svg)\s*>`)
	comments = regexp.MustCompile(`(?s)<!--.*?-->`)
	tags     = regexp.MustCompile(`<[^>]*>`)
	spaces   = regexp.MustCompile(`[\s\x{00a0}]+`)
)

// VisibleText reduces a web page to the words a reader sees, so that per-request
// tokens and markup do not read as a change of the document.
func VisibleText(page []byte) string {
	s := comments.ReplaceAllString(string(page), " ")
	s = dropped.ReplaceAllString(s, " ")
	s = html.UnescapeString(tags.ReplaceAllString(s, " "))
	return strings.TrimSpace(spaces.ReplaceAllString(s, " "))
}

// Digest returns the reference hash of a document in mode.
func Digest(mode string, body []byte) (string, error) {
	switch mode {
	case ModeBytes:
	case ModeText:
		text := VisibleText(body)
		if text == "" {
			return "", errors.New("the page has no text")
		}
		body = []byte(text)
	default:
		return "", fmt.Errorf("mode %q has no hash", mode)
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// plausible reports whether body looks like what the file name promises, so that
// an error or challenge page served with status 200 is not taken for a new
// version of the document.
func plausible(name string, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	head := bytes.TrimSpace(body)
	switch {
	case strings.HasSuffix(name, ".pdf"):
		return bytes.HasPrefix(body, []byte("%PDF"))
	case strings.HasSuffix(name, ".xlsx"):
		return bytes.HasPrefix(body, []byte("PK"))
	case strings.HasSuffix(name, ".json"):
		return json.Valid(body)
	case strings.HasSuffix(name, ".xml"):
		return bytes.HasPrefix(head, []byte("<"))
	case strings.HasSuffix(name, ".txt"):
		return bytes.Contains(body, []byte("Request for Comments"))
	case strings.HasSuffix(name, ".csv"):
		return !bytes.HasPrefix(head, []byte("<"))
	}
	return true
}

var pageBreak = regexp.MustCompile(`\n[^\n]*\[Page \d+\][ \t]*\n\f?\n?(RFC \d+[^\n]*\n)?`)

func flat(s string) string { return spaces.ReplaceAllString(s, " ") }

// Check fetches every source and compares it with its reference. quotes maps an
// RFC number to the phrases the report quotes from it.
func Check(ctx context.Context, l List, get Getter, quotes map[int][]string) Report {
	var r Report
	for _, s := range l.Sources {
		if s.Mode == ModeManual {
			r.Manual = append(r.Manual, s.Name)
			continue
		}
		body, err := get(ctx, s.URL)
		if err == nil && !plausible(s.Name, body) {
			err = errors.New("what arrived is not this kind of document")
		}
		var sum string
		if err == nil {
			sum, err = Digest(s.Mode, body)
		}
		switch {
		case err != nil:
			r.Failed = append(r.Failed, Failure{s.Name, err.Error()})
		case sum == s.SHA256:
			r.Unchanged = append(r.Unchanged, s.Name)
		default:
			r.Changed = append(r.Changed, s.Name)
			if s.RFC != 0 {
				text := flat(pageBreak.ReplaceAllString(string(body), "\n"))
				for _, q := range quotes[s.RFC] {
					if !strings.Contains(text, flat(q)) {
						r.MissingQuotes = append(r.MissingQuotes, MissingQuote{s.RFC, q})
					}
				}
			}
		}
	}
	for _, known := range l.RFCs {
		news, err := rfcNews(ctx, known, get)
		switch {
		case err != nil:
			r.Failed = append(r.Failed, Failure{fmt.Sprintf("RFC %d", known.Number), err.Error()})
		case len(news.ObsoletedBy)+len(news.UpdatedBy) > 0:
			r.RFCNews = append(r.RFCNews, news)
		}
	}
	return r
}

// Status is the part of the RFC Editor record that matters here.
type Status struct {
	ObsoletedBy *[]string `json:"obsoleted_by"`
	UpdatedBy   *[]string `json:"updated_by"`
}

// StatusURL is where the RFC Editor publishes the record of an RFC.
func StatusURL(number int) string {
	return fmt.Sprintf("https://www.rfc-editor.org/rfc/rfc%d.json", number)
}

// ParseStatus reads an RFC Editor record. A document without both fields is not
// a record: reading it as "nothing new" would hide a failure.
func ParseStatus(body []byte) (obsoletedBy, updatedBy []string, err error) {
	var s Status
	if err := json.Unmarshal(body, &s); err != nil || s.ObsoletedBy == nil || s.UpdatedBy == nil {
		return nil, nil, errors.New("not an RFC Editor record")
	}
	return *s.ObsoletedBy, *s.UpdatedBy, nil
}

func rfcNews(ctx context.Context, known RFC, get Getter) (RFCNews, error) {
	body, err := get(ctx, StatusURL(known.Number))
	if err != nil {
		return RFCNews{}, err
	}
	obsoleted, updated, err := ParseStatus(body)
	if err != nil {
		return RFCNews{}, err
	}
	fresh := func(now, before []string) (out []string) {
		for _, x := range now {
			if x = strings.ReplaceAll(strings.TrimSpace(x), " ", ""); x != "" && !slices.Contains(before, x) {
				out = append(out, x)
			}
		}
		return out
	}
	return RFCNews{known.Number, fresh(obsoleted, known.ObsoletedBy), fresh(updated, known.UpdatedBy)}, nil
}
