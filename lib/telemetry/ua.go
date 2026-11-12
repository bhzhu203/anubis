package telemetry

import (
	"strings"

	"github.com/TecharoHQ/anubis/internal"
)

// ClassifyUserAgent returns a coarse class for a User-Agent string. It is used
// for monitoring only and never for access decisions.
func ClassifyUserAgent(ua string) string {
	if ua == "" {
		return "empty"
	}

	lower := strings.ToLower(ua)

	for _, marker := range []string{
		"bot/", "bot;", "bot)", "bot,", " bot",
		"crawler", "spider", "slurp", "headless",
		"playwright", "puppeteer", "selenium", "phantomjs", "scrapy",
		"facebookexternalhit", "embedly", "quora link preview", "outbrain",
	} {
		if strings.Contains(lower, marker) {
			return "crawler"
		}
	}

	for _, marker := range []string{
		"curl/", "wget/", "python-requests", "python-urllib", "python/",
		"go-http-client", "okhttp", "java/", "libwww-perl", "node-fetch",
		"axios/", "httpclient", "ruby", "perl", "php/",
	} {
		if strings.Contains(lower, marker) {
			return "cli"
		}
	}

	for _, marker := range []string{
		"mozilla/", "chrome/", "firefox/", "safari/", "edg/", "opr/",
	} {
		if strings.Contains(lower, marker) {
			return "browser"
		}
	}

	return "other"
}

func hashUserAgent(ua string) string {
	if ua == "" {
		return ""
	}

	sum := internal.SHA256sum(ua)
	return sum[:16]
}
