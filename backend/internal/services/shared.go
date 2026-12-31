package services

import (
	"slices"

	"github.com/trick77/homeguard/internal/filter"
)

// shared are domains many sites use: only single names below them may be in the list.
var shared = []string{
	"akadns.net", "akamai.net", "akamaihd.net", "akamaized.net", "amazonaws.com", "azureedge.net", "b-cdn.net",
	"cloudflare.com", "cloudfront.net", "edgekey.net", "edgesuite.net", "fastly-edge.com", "fastly.net",
	"ggpht.com", "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "icloud.com", "llnwi.net",
	"microsoft.com", "office.net", "windows.net", "zendesk.com",
	// Of one company, but not of one service of it.
	"amazon.com", "amazon.de", "apple.com", "byteoversea.com", "disco-api.com", "fbcdn.net", "ibyteimg.com",
	"ibytedtos.com", "itunes.apple.com", "live-video.net", "media-amazon.com", "mycdn.me", "qq.com", "sinaimg.cn",
	"url.cn",
}

// Shared reports whether many sites or services use this domain, so that the list must not cover all of it.
func Shared(domain string) bool { return slices.Contains(shared, filter.Normalize(domain)) }
