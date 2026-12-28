// Package alloy routes queries across models XBOW-style: weighted random
// per role, adaptive weights from success rate, floor so no model starves.
package alloy

import (
	"math/rand"
	"sync"
)

type Model struct {
	Name   string
	Weight float64
}

type stat struct{ calls, successes int }

type Router struct {
	mu      sync.Mutex
	rng     *rand.Rand
	roles   map[string][]Model
	weights map[string]float64
	stats   map[string]*stat
}

func New(seed int64, roles map[string][]Model) *Router {
	r := &Router{rng: rand.New(rand.NewSource(seed)), roles: roles,
		weights: map[string]float64{}, stats: map[string]*stat{}}
	for _, ms := range roles {
		for _, m := range ms {
			r.weights[m.Name] = m.Weight
			r.stats[m.Name] = &stat{}
		}
	}
	return r
}

func (r *Router) Pick(role string) Model {
	r.mu.Lock()
	defer r.mu.Unlock()
	ms := r.roles[role]
	total := 0.0
	for _, m := range ms {
		total += r.weights[m.Name]
	}
	x := r.rng.Float64() * total
	for _, m := range ms {
		x -= r.weights[m.Name]
		if x <= 0 {
			return m
		}
	}
	return ms[len(ms)-1]
}

func (r *Router) PickPair(role string) (Model, Model) {
	a := r.Pick(role)
	for i := 0; i < 20; i++ {
		if b := r.Pick(role); b.Name != a.Name {
			return a, b
		}
	}
	return a, a
}

func (r *Router) Record(model string, success bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats[model]
	if s == nil {
		return
	}
	s.calls++
	if success {
		s.successes++
	}
	rate := float64(s.successes) / float64(s.calls)
	if rate < 0.05 {
		rate = 0.05
	}
	r.weights[model] = rate
}

func (r *Router) SuccessRate(model string) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats[model]
	if s == nil || s.calls == 0 {
		return 0
	}
	return float64(s.successes) / float64(s.calls)
}
