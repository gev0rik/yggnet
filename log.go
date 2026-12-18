package yggnet

import (
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// LogLevel selects the verbosity of the logger returned by NewLogger.
type LogLevel int

const (
	LogError LogLevel = iota
	LogWarn
	LogInfo
	LogDebug
	LogTrace
)

// NewLogger returns a core.Logger-compatible leveled logger. A nil
// writer discards all output.
func NewLogger(w io.Writer, level LogLevel) core.Logger {
	var out *log.Logger
	if w == nil {
		out = log.New(io.Discard, "", 0)
	} else {
		out = log.New(w, "", log.LstdFlags)
	}
	return &leveledLogger{out: out, level: level}
}

type leveledLogger struct {
	out   *log.Logger
	level LogLevel
}

func (l *leveledLogger) output(level LogLevel, msg string) {
	if level > l.level {
		return
	}
	l.out.Print(strings.TrimRight(msg, "\n"))
}

func (l *leveledLogger) Printf(format string, a ...any) {
	l.output(LogInfo, fmt.Sprintf(format, a...))
}

func (l *leveledLogger) Println(a ...any) {
	l.output(LogInfo, fmt.Sprintln(a...))
}

func (l *leveledLogger) Infof(format string, a ...any) {
	l.output(LogInfo, fmt.Sprintf(format, a...))
}

func (l *leveledLogger) Infoln(a ...any) {
	l.output(LogInfo, fmt.Sprintln(a...))
}

func (l *leveledLogger) Warnf(format string, a ...any) {
	l.output(LogWarn, fmt.Sprintf(format, a...))
}

func (l *leveledLogger) Warnln(a ...any) {
	l.output(LogWarn, fmt.Sprintln(a...))
}

func (l *leveledLogger) Errorf(format string, a ...any) {
	l.output(LogError, fmt.Sprintf(format, a...))
}

func (l *leveledLogger) Errorln(a ...any) {
	l.output(LogError, fmt.Sprintln(a...))
}

func (l *leveledLogger) Debugf(format string, a ...any) {
	l.output(LogDebug, fmt.Sprintf(format, a...))
}

func (l *leveledLogger) Debugln(a ...any) {
	l.output(LogDebug, fmt.Sprintln(a...))
}

func (l *leveledLogger) Traceln(a ...any) {
	l.output(LogTrace, fmt.Sprintln(a...))
}
