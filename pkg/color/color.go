package color

import (
	"fmt"
	"strings"
)

// ANSI color codes
const (
	Reset     = "\033[0m"
	Bold      = "\033[1m"
	Dim       = "\033[2m"
	Red       = "\033[31m"
	Green     = "\033[32m"
	Yellow    = "\033[33m"
	Blue      = "\033[34m"
	Magenta   = "\033[35m"
	Cyan      = "\033[36m"
	White     = "\033[37m"
	BgRed     = "\033[41m"
	BgYellow  = "\033[43m"
	BgGreen   = "\033[42m"
	Orange    = "\033[38;5;208m"
	Gray      = "\033[90m"
	BrightRed = "\033[91m"
)

func Banner(s string) string {
	return Cyan + Bold + s + Reset
}

func PrintBanner() {
	fmt.Println(Cyan + Bold + `
╔══════════════════════════════════════════════════════════════════╗
║  ██████╗  ██████╗  ██████╗██╗  ██╗███████╗██████╗               ║
║  ██╔══██╗██╔═══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗              ║
║  ██║  ██║██║   ██║██║     █████╔╝ █████╗  ██████╔╝              ║
║  ██║  ██║██║   ██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗              ║
║  ██████╔╝╚██████╔╝╚██████╗██║  ██╗███████╗██║  ██║              ║
║  ╚═════╝  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝              ║
║                                                                  ║
║         S C A N N E R  ·  v1.0.0  ·  Docker Security           ║
╚══════════════════════════════════════════════════════════════════╝` + Reset)
	fmt.Println()
}

func Infof(format string, args ...interface{}) {
	fmt.Printf(Cyan+format+Reset, args...)
}

func Successf(format string, args ...interface{}) {
	fmt.Printf(Green+format+Reset, args...)
}

func Warnf(format string, args ...interface{}) {
	fmt.Printf(Yellow+format+Reset, args...)
}

func Errorf(format string, args ...interface{}) {
	fmt.Printf(BrightRed+format+Reset, args...)
}

func Stepf(format string, args ...interface{}) {
	fmt.Printf(Bold+Cyan+format+Reset+"\n", args...)
}

// SeverityColor returns the ANSI color for a severity level
func SeverityColor(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return BgRed + Bold + White
	case "HIGH":
		return BrightRed + Bold
	case "MEDIUM":
		return Orange + Bold
	case "LOW":
		return Yellow
	case "INFO":
		return Blue
	default:
		return Gray
	}
}

// SeverityBadge returns a colored badge string for severity
func SeverityBadge(severity string) string {
	sev := strings.ToUpper(severity)
	col := SeverityColor(sev)
	padded := fmt.Sprintf(" %-8s", sev)
	return col + padded + Reset
}

// SeverityColored wraps text in severity color
func SeverityColored(severity, text string) string {
	return SeverityColor(severity) + text + Reset
}

func Bold_(s string) string {
	return Bold + s + Reset
}

func Dim_(s string) string {
	return Dim + s + Reset
}

func Cyan_(s string) string {
	return Cyan + s + Reset
}

func Green_(s string) string {
	return Green + s + Reset
}

func Red_(s string) string {
	return Red + s + Reset
}

func Yellow_(s string) string {
	return Yellow + s + Reset
}

func Gray_(s string) string {
	return Gray + s + Reset
}

func Magenta_(s string) string {
	return Magenta + s + Reset
}

// SeverityEmoji returns an emoji for a severity level
func SeverityEmoji(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "🔴"
	case "HIGH":
		return "🟠"
	case "MEDIUM":
		return "🟡"
	case "LOW":
		return "🔵"
	case "INFO":
		return "⚪"
	default:
		return "⚫"
	}
}

// HorizontalRule prints a separator
func HorizontalRule() string {
	return Gray + strings.Repeat("─", 70) + Reset
}

// Box prints a box with a title
func Box(title string) string {
	return Bold + Cyan + "┌─ " + title + " " + strings.Repeat("─", max(0, 66-len(title))) + "┐" + Reset
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
