package dns

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// Locator tells where a client address is, as ISO country and continent codes.
type Locator func(netip.Addr) (country, continent string)

// openGeoIP reads a database in MaxMind format (GeoLite2 or DB-IP Lite
// country or city editions). Databases are supplied by the operator.
func openGeoIP(path string) (Locator, func() error, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("geoip database: %w", err)
	}
	return func(a netip.Addr) (string, string) {
		var out struct {
			Country struct {
				ISO string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
			Continent struct {
				Code string `maxminddb:"code"`
			} `maxminddb:"continent"`
		}
		if err := db.Lookup(net.IP(a.Unmap().AsSlice()), &out); err != nil {
			return "", ""
		}
		return out.Country.ISO, out.Continent.Code
	}, db.Close, nil
}

// byGeography picks the region listing the country of the client, else its
// continent.
func (s *Server) byGeography(a netip.Addr) *Region {
	if s.Locate == nil {
		return nil
	}
	country, continent := s.Locate(a)
	match := func(list []string, code string) bool {
		return code != "" && slices.ContainsFunc(list, func(c string) bool { return strings.EqualFold(c, code) })
	}
	for i := range s.cfg.Regions {
		if match(s.cfg.Regions[i].Countries, country) {
			return &s.cfg.Regions[i]
		}
	}
	for i := range s.cfg.Regions {
		if match(s.cfg.Regions[i].Continents, continent) {
			return &s.cfg.Regions[i]
		}
	}
	return nil
}
