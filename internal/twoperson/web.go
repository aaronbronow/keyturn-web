package twoperson

import "embed"

// WebFS embeds the self-contained mobile QR UI, webcam booth, and virtual terminal simulator.
//
//go:embed web
var WebFS embed.FS
