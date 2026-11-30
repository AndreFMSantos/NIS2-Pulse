// Command gensources writes internal/sourcewatch/sources.json from the verified
// document library, so that no reference hash is ever typed by hand.
//
// Usage, after the library copies were checked:
//
//	go run ./tools/gensources -vault <official-docs dir> -out internal/sourcewatch/sources.json
//
// The known state of each RFC is read from the RFC Editor at generation time:
// review what the command prints before committing the new list.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/sourcewatch"
)

// Documents kept in the library only as history, or replaced by a newer one.
var notWatched = []string{"rfc7489.txt", "rfc8624.txt", "cncs-qnrcs-2019.pdf", "cncs-quadro-avaliacao-capacidades.pdf"}

// Downloads that were measured not to work for a program.
var byHandFiles = map[string]string{
	"cncs-relatorio-consulta-publica.pdf": "the CNCS site resets the connection of a program",
}

// Pages that need a browser: amendments, new instructions and new publications.
var byHandPages = []sourcewatch.Source{
	{Name: "dr-modificacoes-dl-125-2025", URL: "https://diariodarepublica.pt/dr/detalhe/decreto-lei/125-2025-962603401", Why: "amendments to the Decree-Law; the page needs JavaScript"},
	{Name: "dr-modificacoes-regulamento-756-2026", URL: "https://diariodarepublica.pt/dr/detalhe/regulamento/756-2026-1134399056", Why: "rectifications and amendments; the page needs JavaScript"},
	{Name: "cncs-instrucoes-tecnicas", URL: "https://www.cncs.gov.pt/pt/regime-juridico/", Why: "new technical instructions; the site needs a browser"},
	{Name: "eurlex-nis2-alteracoes", URL: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj/por", Why: "amending or implementing acts of the Directive"},
	{Name: "eurlex-2024-2690-alteracoes", URL: "https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj/por", Why: "rectifications and amending acts"},
	{Name: "enisa-publicacoes", URL: "https://www.enisa.europa.eu/publications", Why: "new versions of the ENISA guidance"},
}

// RFCs the report or the code relies on that are not in the library.
var extraRFCs = []int{2181, 6811, 8301, 8463}

var rfcFile = regexp.MustCompile(`^rfc(\d+)\.txt$`)

// build turns the library into the watched sources, refusing a local copy that is
// not the one pinned as verified.
func build(vault string) ([]sourcewatch.Source, error) {
	manifest, err := os.ReadFile(filepath.Join(vault, "manifest.tsv"))
	if err != nil {
		return nil, err
	}
	sums, err := os.ReadFile(filepath.Join(vault, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	pinned := map[string]string{}
	for _, l := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pinned[strings.TrimPrefix(f[1], "files/")] = f[0]
		}
	}
	var out []sourcewatch.Source
	for _, l := range strings.Split(string(manifest), "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 3 || strings.HasPrefix(l, "#") || slices.Contains(notWatched, f[0]) {
			continue
		}
		s := sourcewatch.Source{Name: f[0], URL: f[1]}
		if why, ok := byHandFiles[s.Name]; ok || f[2] == "manual" {
			if !ok {
				why = "no stable download address"
			}
			s.Mode, s.Why = sourcewatch.ModeManual, why
			out = append(out, s)
			continue
		}
		body, err := os.ReadFile(filepath.Join(vault, "files", s.Name))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != pinned[s.Name] {
			return nil, fmt.Errorf("%s: the local copy differs from SHA256SUMS", s.Name)
		}
		s.Mode = sourcewatch.ModeBytes
		if strings.HasSuffix(s.Name, ".html") {
			s.Mode = sourcewatch.ModeText
		}
		if s.SHA256, err = sourcewatch.Digest(s.Mode, body); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Name, err)
		}
		if m := rfcFile.FindStringSubmatch(s.Name); m != nil {
			s.RFC, _ = strconv.Atoi(m[1])
		}
		out = append(out, s)
	}
	for _, p := range byHandPages {
		p.Mode = sourcewatch.ModeManual
		out = append(out, p)
	}
	return out, nil
}

func fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func run(vault, out string) error {
	list := sourcewatch.List{}
	var err error
	if list.Sources, err = build(vault); err != nil {
		return err
	}
	numbers := slices.Clone(extraRFCs)
	for _, s := range list.Sources {
		if s.RFC != 0 {
			numbers = append(numbers, s.RFC)
		}
	}
	slices.Sort(numbers)
	for _, n := range slices.Compact(numbers) {
		body, err := fetch(context.Background(), sourcewatch.StatusURL(n))
		if err != nil {
			return fmt.Errorf("RFC %d: %w", n, err)
		}
		obsoleted, updated, err := sourcewatch.ParseStatus(body)
		if err != nil {
			return fmt.Errorf("RFC %d: %w", n, err)
		}
		tidy := func(in []string) (o []string) {
			for _, x := range in {
				if x = strings.ReplaceAll(strings.TrimSpace(x), " ", ""); x != "" {
					o = append(o, x)
				}
			}
			return o
		}
		r := sourcewatch.RFC{Number: n, ObsoletedBy: tidy(obsoleted), UpdatedBy: tidy(updated)}
		if len(r.ObsoletedBy)+len(r.UpdatedBy) > 0 {
			fmt.Printf("RFC %d: obsoleted by %v, updated by %v\n", n, r.ObsoletedBy, r.UpdatedBy)
		}
		list.RFCs = append(list.RFCs, r)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	fmt.Printf("%d sources, %d RFCs\n", len(list.Sources), len(list.RFCs))
	return os.WriteFile(out, append(raw, '\n'), 0o644) //nolint:gosec // a source file of the repository
}

func main() {
	vault := flag.String("vault", "", "official-docs directory of the verified library")
	out := flag.String("out", "internal/sourcewatch/sources.json", "output file")
	flag.Parse()
	if err := run(*vault, *out); err != nil {
		fmt.Fprintln(os.Stderr, "gensources:", err)
		os.Exit(1)
	}
}
