package auditor

import (
	"fmt"
	"sort"
	"strings"

	"github.com/adhir2099/env-guard/internal/dotenv"
	"github.com/adhir2099/env-guard/internal/scanner"
)

// DiffOptions configures how two .env files are compared.
type DiffOptions struct {
	MaskSecrets bool     // Redact sensitive keys and secret-like values in diff output
	IgnoreKeys  []string // Variable names excluded from comparison
}

// DiffEntry describes a key that exists in only one of the two compared files.
type DiffEntry struct {
	Key    string `json:"key"`
	Line   int    `json:"line"`
	Value  string `json:"value"`
	Masked bool   `json:"masked,omitempty"`
}

// DiffChange describes a key present in both files whose values differ.
type DiffChange struct {
	Key        string `json:"key"`
	LeftLine   int    `json:"leftLine"`
	RightLine  int    `json:"rightLine"`
	LeftValue  string `json:"leftValue"`
	RightValue string `json:"rightValue"`
	Masked     bool   `json:"masked,omitempty"`
}

// DiffReport summarizes key and value differences between two .env files.
type DiffReport struct {
	LeftPath       string       `json:"leftPath"`
	RightPath      string       `json:"rightPath"`
	LeftKeys       int          `json:"leftKeys"`
	RightKeys      int          `json:"rightKeys"`
	OnlyInLeft     []DiffEntry  `json:"onlyInLeft"`
	OnlyInRight    []DiffEntry  `json:"onlyInRight"`
	Changed        []DiffChange `json:"changed"`
	UnchangedCount int          `json:"unchangedCount"`
	HasDiff        bool         `json:"hasDiff"`
}

// Diff compares two .env files and reports missing, extra, and changed variables.
func Diff(leftPath, rightPath string, opts DiffOptions) (*DiffReport, error) {
	leftDoc, err := dotenv.ParseFile(leftPath)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", leftPath, err)
	}
	rightDoc, err := dotenv.ParseFile(rightPath)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", rightPath, err)
	}

	ignored := makeIgnoreSet(opts.IgnoreKeys)

	rep := &DiffReport{
		LeftPath:    leftPath,
		RightPath:   rightPath,
		LeftKeys:    len(leftDoc.ByKey),
		RightKeys:   len(rightDoc.ByKey),
		OnlyInLeft:  make([]DiffEntry, 0),
		OnlyInRight: make([]DiffEntry, 0),
		Changed:     make([]DiffChange, 0),
	}

	allKeysSet := make(map[string]bool, len(leftDoc.ByKey)+len(rightDoc.ByKey))
	for k := range leftDoc.ByKey {
		allKeysSet[k] = true
	}
	for k := range rightDoc.ByKey {
		allKeysSet[k] = true
	}

	allKeys := make([]string, 0, len(allKeysSet))
	for k := range allKeysSet {
		allKeys = append(allKeys, k)
	}
	sort.Strings(allKeys)

	for _, k := range allKeys {
		if ignored[k] {
			continue
		}
		leftEntry, inLeft := leftDoc.ByKey[k]
		rightEntry, inRight := rightDoc.ByKey[k]

		if (inLeft && leftEntry.Ignored) || (inRight && rightEntry.Ignored) {
			continue
		}

		switch {
		case inLeft && !inRight:
			val, masked := formatDiffValue(k, leftEntry.Value, opts.MaskSecrets)
			rep.OnlyInLeft = append(rep.OnlyInLeft, DiffEntry{
				Key:    k,
				Line:   leftEntry.Line,
				Value:  val,
				Masked: masked,
			})
		case !inLeft && inRight:
			val, masked := formatDiffValue(k, rightEntry.Value, opts.MaskSecrets)
			rep.OnlyInRight = append(rep.OnlyInRight, DiffEntry{
				Key:    k,
				Line:   rightEntry.Line,
				Value:  val,
				Masked: masked,
			})
		case leftEntry.Value != rightEntry.Value:
			maskBoth := opts.MaskSecrets && (shouldMaskEntry(k, leftEntry.Value) || shouldMaskEntry(k, rightEntry.Value))
			lv := displaySingleLine(leftEntry.Value)
			rv := displaySingleLine(rightEntry.Value)
			if maskBoth {
				lv = scanner.MaskString(leftEntry.Value)
				rv = scanner.MaskString(rightEntry.Value)
			}
			rep.Changed = append(rep.Changed, DiffChange{
				Key:        k,
				LeftLine:   leftEntry.Line,
				RightLine:  rightEntry.Line,
				LeftValue:  lv,
				RightValue: rv,
				Masked:     maskBoth,
			})
		default:
			rep.UnchangedCount++
		}
	}

	rep.HasDiff = len(rep.OnlyInLeft) > 0 || len(rep.OnlyInRight) > 0 || len(rep.Changed) > 0
	return rep, nil
}

func shouldMaskEntry(key, val string) bool {
	if strings.TrimSpace(val) == "" {
		return false
	}
	if scanner.IsSensitiveKeyName(key) {
		return true
	}
	tmpDoc := &dotenv.Document{
		Path:    "diff",
		Entries: []dotenv.Entry{{Key: key, Value: val, Line: 1}},
	}
	return len(scanner.ScanDocument(tmpDoc)) > 0
}

func formatDiffValue(key, val string, maskSecrets bool) (string, bool) {
	if maskSecrets && shouldMaskEntry(key, val) {
		return scanner.MaskString(val), true
	}
	return displaySingleLine(val), false
}

func displaySingleLine(val string) string {
	return strings.ReplaceAll(strings.ReplaceAll(val, "\r", ""), "\n", `\n`)
}
