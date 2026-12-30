package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"strings"
)

//go:embed report.html
var source string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"stamp": stamp, "ports": ports, "detail": detail, "name": name, "state": state, "confidence": confidence, "port": port,
	"join": func(m any) string { return strings.Trim(strings.ReplaceAll(fmt.Sprint(m), " ", ", "), "[]") },
}).Parse(source))
