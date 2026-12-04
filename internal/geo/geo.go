// Package geo places nodes and backends on the map. Locations come from the
// operator, either as coordinates or as a known region code.
package geo

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Location is where something runs.
type Location struct {
	Region   string  `json:"region,omitempty" yaml:"region,omitempty"`
	Provider string  `json:"provider,omitempty" yaml:"provider,omitempty"`
	Lat      float64 `json:"lat,omitempty" yaml:"lat,omitempty"`
	Lon      float64 `json:"lon,omitempty" yaml:"lon,omitempty"`
}

// Placed reports whether the location has coordinates.
func (l Location) Placed() bool { return l.Lat != 0 || l.Lon != 0 }

// Validate checks the ranges.
func (l Location) Validate() error {
	if len(l.Region) > 64 || len(l.Provider) > 64 {
		return fmt.Errorf("region and provider are limited to 64 characters")
	}
	if math.IsNaN(l.Lat) || math.IsNaN(l.Lon) || math.Abs(l.Lat) > 90 || math.Abs(l.Lon) > 180 {
		return fmt.Errorf("coordinates out of range")
	}
	return nil
}

// regions holds approximate coordinates of common cloud regions.
var regions = map[string][2]float64{
	// AWS
	"us-east-1": {38.9, -77.4}, "us-east-2": {40.0, -83.0}, "us-west-1": {37.4, -121.9}, "us-west-2": {45.8, -119.7},
	"ca-central-1": {45.5, -73.6}, "sa-east-1": {-23.5, -46.6}, "eu-west-1": {53.3, -6.3}, "eu-west-2": {51.5, -0.1},
	"eu-west-3": {48.9, 2.4}, "eu-central-1": {50.1, 8.7}, "eu-north-1": {59.3, 18.1}, "eu-south-1": {45.5, 9.2},
	"me-south-1": {26.1, 50.6}, "af-south-1": {-33.9, 18.4}, "ap-south-1": {19.1, 72.9}, "ap-southeast-1": {1.3, 103.8},
	"ap-southeast-2": {-33.9, 151.2}, "ap-northeast-1": {35.7, 139.7}, "ap-northeast-2": {37.6, 127.0}, "ap-east-1": {22.3, 114.2},
	// Google Cloud
	"us-central1": {41.3, -95.9}, "us-east1": {33.2, -80.0}, "southamerica-east1": {-23.5, -46.6}, "europe-west1": {50.5, 3.8},
	"europe-west3": {50.1, 8.7}, "asia-east1": {24.1, 120.5}, "asia-northeast1": {35.7, 139.7}, "australia-southeast1": {-33.9, 151.2},
	// Azure
	"eastus": {37.4, -79.8}, "westus": {37.8, -122.4}, "brazilsouth": {-23.5, -46.6}, "westeurope": {52.4, 4.9},
	"northeurope": {53.3, -6.3}, "southeastasia": {1.3, 103.8}, "japaneast": {35.7, 139.7},
	// Hetzner
	"fsn1": {50.5, 12.4}, "nbg1": {49.5, 11.1}, "hel1": {60.2, 24.9}, "ash": {39.0, -77.5}, "hil": {45.5, -122.9}, "sin": {1.3, 103.8},
	// Brazil, for self-hosted sites
	"br-sao-paulo": {-23.55, -46.63}, "br-rio": {-22.9, -43.2}, "br-brasilia": {-15.8, -47.9}, "br-recife": {-8.05, -34.9},
	"br-fortaleza": {-3.7, -38.5}, "br-porto-alegre": {-30.0, -51.2}, "br-manaus": {-3.1, -60.0},
}

// Resolve fills missing coordinates from the region code.
func Resolve(l Location) Location {
	if !l.Placed() {
		if c, ok := regions[strings.ToLower(l.Region)]; ok {
			l.Lat, l.Lon = c[0], c[1]
		}
	}
	return l
}

// Parse builds a location from agent options; coordinates is "lat,lon".
func Parse(region, provider, coordinates string) (Location, error) {
	l := Location{Region: region, Provider: provider}
	if coordinates != "" {
		a, b, ok := strings.Cut(coordinates, ",")
		lat, err1 := strconv.ParseFloat(strings.TrimSpace(a), 64)
		lon, err2 := strconv.ParseFloat(strings.TrimSpace(b), 64)
		if !ok || err1 != nil || err2 != nil {
			return l, fmt.Errorf("location must be \"latitude,longitude\"")
		}
		l.Lat, l.Lon = lat, lon
	}
	return Resolve(l), l.Validate()
}
