package control

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

// Param is an input of an extension.
type Param struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Default string `json:"default"`
}

// Extension is a ready made configuration that can be added to a cluster.
type Extension struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Category    string  `json:"category"`
	Description string  `json:"description"`
	Params      []Param `json:"params"`
	build       func(c *model.Config, p map[string]string) error
}

var (
	paramName     = Param{"name", "Nome", "app"}
	paramPort     = Param{"port", "Porta pública", "8080"}
	paramHost     = Param{"host", "Domínio (opcional)", ""}
	paramBackends = Param{"backends", "Backends host:porta, separados por vírgula", "10.0.0.11:8080,10.0.0.12:8080"}
)

func backends(list string) []model.Backend {
	var out []model.Backend
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, model.Backend{Name: "srv" + strconv.Itoa(len(out)+1), Address: a})
		}
	}
	return out
}

// listener returns an existing listener of the protocol and port or adds one.
func listener(c *model.Config, name, protocol, port string) (string, error) {
	n, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil {
		return "", fmt.Errorf("invalid port %q", port)
	}
	for _, l := range c.Listeners {
		if l.Port == n && l.Protocol == protocol {
			return l.Name, nil
		}
	}
	c.Listeners = append(c.Listeners, model.Listener{Name: name, Protocol: protocol, Port: n})
	return name, nil
}

func pool(c *model.Config, p model.Pool) error {
	if c.Pool(p.Name) != nil {
		return fmt.Errorf("pool %q already exists; choose another name", p.Name)
	}
	if len(p.Backends) == 0 {
		return fmt.Errorf("at least one backend is required")
	}
	c.Pools = append(c.Pools, p)
	return nil
}

func hosts(p map[string]string) []string {
	if h := strings.TrimSpace(p["host"]); h != "" {
		return []string{h}
	}
	return nil
}

// web adds an http listener, a pool with health checks and a route.
func web(c *model.Config, p map[string]string, adjust func(*model.Pool, *model.Route)) error {
	l, err := listener(c, p["name"], model.ProtoHTTP, p["port"])
	if err != nil {
		return err
	}
	pl := model.Pool{Name: p["name"], Backends: backends(p["backends"]), HealthCheck: &model.HealthCheck{}}
	r := model.Route{Name: p["name"], Listener: l, Pool: p["name"], Hosts: hosts(p)}
	adjust(&pl, &r)
	if err := pool(c, pl); err != nil {
		return err
	}
	c.Routes = append(c.Routes, r)
	return nil
}

func release(c *model.Config, p map[string]string, stable, next int) error {
	l, err := listener(c, p["name"], model.ProtoHTTP, p["port"])
	if err != nil {
		return err
	}
	for suffix, list := range map[string]string{"-stable": p["backends"], "-next": p["next"]} {
		if err := pool(c, model.Pool{Name: p["name"] + suffix, Backends: backends(list), HealthCheck: &model.HealthCheck{}}); err != nil {
			return err
		}
	}
	slices.SortFunc(c.Pools, func(a, b model.Pool) int { return strings.Compare(a.Name, b.Name) })
	c.Routes = append(c.Routes, model.Route{Name: p["name"], Listener: l, Hosts: hosts(p), Split: []model.WeightedTo{
		{Pool: p["name"] + "-stable", Weight: stable}, {Pool: p["name"] + "-next", Weight: next}}})
	return nil
}

var paramNext = Param{"next", "Backends da nova versão", "10.0.0.21:8080"}

var catalog = []*Extension{
	{ID: "web-ha", Name: "Aplicação web com alta disponibilidade", Category: "Tráfego",
		Description: "Listener HTTP, health checks e failover entre os backends.",
		Params:      []Param{paramName, paramPort, paramHost, paramBackends},
		build: func(c *model.Config, p map[string]string) error {
			return web(c, p, func(*model.Pool, *model.Route) {})
		}},
	{ID: "api-protection", Name: "API protegida", Category: "Segurança",
		Description: "Rate limit, circuit breaker e ejeção de backends com erro.",
		Params:      []Param{paramName, paramPort, paramHost, paramBackends, {"rps", "Requisições por segundo", "100"}},
		build: func(c *model.Config, p map[string]string) error {
			rps, err := strconv.Atoi(p["rps"])
			if err != nil || rps < 1 {
				return fmt.Errorf("invalid rate %q", p["rps"])
			}
			return web(c, p, func(pl *model.Pool, r *model.Route) {
				r.Limit = &model.RateLimit{RequestsPerSecond: rps, Burst: rps * 2}
				pl.Circuit = &model.Circuit{MaxConnections: 1024, MaxPendingRequests: 512, MaxRequests: 2048, MaxRetries: 16}
				pl.Outlier = &model.Outlier{Consecutive5xx: 3}
			})
		}},
	{ID: "sticky-sessions", Name: "Sessões fixas", Category: "Tráfego",
		Description: "Mantém cada cliente no mesmo backend por cookie.",
		Params:      []Param{paramName, paramPort, paramHost, paramBackends},
		build: func(c *model.Config, p map[string]string) error {
			return web(c, p, func(pl *model.Pool, r *model.Route) {
				pl.Algorithm = model.AlgoRingHash
				r.Sticky = &model.Sticky{Cookie: "oh_session", TTL: model.Duration(8 * time.Hour)}
			})
		}},
	{ID: "canary", Name: "Release canário 90/10", Category: "Releases",
		Description: "Envia 10% do tráfego à nova versão.",
		Params:      []Param{paramName, paramPort, paramHost, paramBackends, paramNext},
		build:       func(c *model.Config, p map[string]string) error { return release(c, p, 90, 10) }},
	{ID: "blue-green", Name: "Blue-green", Category: "Releases",
		Description: "Duas versões prontas; a nova começa sem tráfego.",
		Params:      []Param{paramName, paramPort, paramHost, paramBackends, paramNext},
		build:       func(c *model.Config, p map[string]string) error { return release(c, p, 100, 0) }},
	{ID: "tcp-service", Name: "Serviço TCP (banco, fila)", Category: "Tráfego",
		Description: "Balanceamento de camada 4 com health check TCP.",
		Params:      []Param{paramName, {"port", "Porta pública", "5432"}, {"backends", "Backends host:porta", "10.0.0.31:5432,10.0.0.32:5432"}},
		build: func(c *model.Config, p map[string]string) error {
			if err := pool(c, model.Pool{Name: p["name"], Backends: backends(p["backends"]), HealthCheck: &model.HealthCheck{Type: "tcp"}}); err != nil {
				return err
			}
			n, err := strconv.Atoi(p["port"])
			if err != nil {
				return fmt.Errorf("invalid port %q", p["port"])
			}
			c.Listeners = append(c.Listeners, model.Listener{Name: p["name"], Protocol: model.ProtoTCP, Port: n, Pool: p["name"]})
			return nil
		}},
	{ID: "adaptive-shadow", Name: "Inteligência adaptativa (sombra)", Category: "Inteligência",
		Description: "Calcula pesos adaptativos sem aplicá-los, para avaliação.",
		build: func(c *model.Config, _ map[string]string) error {
			c.Adaptive.Mode = model.AdaptiveShadow
			return nil
		}},
}

// Apply returns base with the extension added, validated.
func (e *Extension) Apply(base *model.Config, params map[string]string) (*model.Config, error) {
	p := map[string]string{}
	for _, d := range e.Params {
		p[d.Name] = d.Default
		if v, ok := params[d.Name]; ok {
			p[d.Name] = v
		}
		if len(p[d.Name]) > 4096 {
			return nil, fmt.Errorf("parameter %s is too long", d.Name)
		}
	}
	c := base.Clone()
	if err := e.build(c, p); err != nil {
		return nil, err
	}
	c.ApplyDefaults()
	return c, c.Validate()
}

func (s *Server) marketplace(w http.ResponseWriter, _ *http.Request, _ caller) error {
	respond(w, http.StatusOK, catalog)
	return nil
}

// install adds an extension to a cluster, creating it if needed. With
// preview set nothing is saved.
func (s *Server) installExtension(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		Cluster string
		Params  map[string]string
		Preview bool
	}
	if err := readJSON(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := validName("cluster", in.Cluster); err != nil {
		return err
	}
	i := slices.IndexFunc(catalog, func(e *Extension) bool { return e.ID == r.PathValue("id") })
	if i < 0 {
		return errorf(http.StatusNotFound, "extension not found")
	}
	base, match := model.Empty(), ""
	if cl := c.st.Clusters[store.ClusterKey(c.org, in.Cluster)]; cl != nil {
		base, match = cl.Current().Config, cl.Current().Revision
	}
	cfg, err := catalog[i].Apply(base, in.Params)
	if err != nil {
		return errorf(http.StatusUnprocessableEntity, "%v", err)
	}
	if in.Preview {
		if err := s.checkTenantConfig(cfg); err != nil {
			return err
		}
		doc, err := cfg.YAML()
		if err != nil {
			return err
		}
		respond(w, http.StatusOK, map[string]string{"yaml": string(doc)})
		return nil
	}
	rev, err := s.install(r, c, in.Cluster, cfg, match, "marketplace.install "+catalog[i].ID)
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, map[string]string{"revision": rev})
	return nil
}
