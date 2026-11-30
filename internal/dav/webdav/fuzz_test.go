package webdav

import (
	"bytes"
	"testing"
)

func FuzzReadPropfind(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`))
	f.Add([]byte(`<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/><D:getcontentlength/></D:prop></D:propfind>`))
	f.Add([]byte(`<?xml version="1.0"?><D:propfind xmlns:D="DAV:" xmlns:bad=""><D:prop><bad:x/></D:prop></D:propfind>`))
	f.Add([]byte(`<not-xml`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxXMLBodyBytes {
			return
		}
		_, _, _ = readPropfind(bytes.NewReader(data))
	})
}

func FuzzReadProppatch(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/"><D:set><D:prop><Z:a>1</Z:a></D:prop></D:set></D:propertyupdate>`))
	f.Add([]byte(`<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><Z:a xmlns:Z="http://example.com/"/></D:prop></D:remove></D:propertyupdate>`))
	f.Add([]byte(`<>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxXMLBodyBytes {
			return
		}
		_, _, _ = readProppatch(bytes.NewReader(data))
	})
}

func FuzzReadLockInfo(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>mailto:a@b</D:href></D:owner></D:lockinfo>`))
	f.Add([]byte(`<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxXMLBodyBytes {
			return
		}
		_, _, _ = readLockInfo(bytes.NewReader(data))
	})
}

func FuzzParseIfHeader(f *testing.F) {
	f.Add(`(<urn:uuid:1234>)`)
	f.Add(`<https://dav.example.com/dav/home/a> (<urn:uuid:1234> ["etag"]) (Not <DAV:no-lock>)`)
	f.Add(`(Not ["abc"] <opaquelocktoken:xyz>)`)
	f.Add(`(((`)

	f.Fuzz(func(t *testing.T, hdr string) {
		_, _ = parseIfHeader(hdr)
	})
}
