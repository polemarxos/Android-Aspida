package engine

import "strings"

// Lists can hold "!#if <condition>" … "!#else" … "!#endif" blocks: rules only for some
// browsers or blockers. Aspida counts as uBlock on a phone, in no particular browser.
var listEnv = map[string]bool{"ext_ublock": true, "env_mobile": true}

// condTrue evaluates a condition like "env_mobile && !ext_ubol" (!, &&, ||, parentheses).
func condTrue(s string) bool {
	p := &condParser{s: strings.ReplaceAll(s, " ", "")}
	return p.or()
}

type condParser struct{ s string }

func (p *condParser) or() bool {
	v := p.and()
	for strings.HasPrefix(p.s, "||") {
		p.s = p.s[2:]
		w := p.and()
		v = v || w
	}
	return v
}

func (p *condParser) and() bool {
	v := p.not()
	for strings.HasPrefix(p.s, "&&") {
		p.s = p.s[2:]
		w := p.not()
		v = v && w
	}
	return v
}

func (p *condParser) not() bool {
	if strings.HasPrefix(p.s, "!") {
		p.s = p.s[1:]
		return !p.not()
	}
	if strings.HasPrefix(p.s, "(") {
		p.s = p.s[1:]
		v := p.or()
		p.s = strings.TrimPrefix(p.s, ")")
		return v
	}
	i := 0
	for i < len(p.s) && !strings.ContainsRune("!&|()", rune(p.s[i])) {
		i++
	}
	name := p.s[:i]
	p.s = p.s[i:]
	return listEnv[name]
}

// listGate follows !#if blocks line by line: use reports whether a rule line applies.
type listGate struct{ stack []bool } // per open block: is its current branch on

func (g *listGate) on() bool {
	for _, v := range g.stack {
		if !v {
			return false
		}
	}
	return true
}

// use returns false for directive lines and for rules in branches that are off.
func (g *listGate) use(line string) bool {
	t := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(t, "!#if "):
		g.stack = append(g.stack, condTrue(t[5:]))
		return false
	case t == "!#else":
		if n := len(g.stack); n > 0 {
			g.stack[n-1] = !g.stack[n-1]
		}
		return false
	case t == "!#endif":
		if n := len(g.stack); n > 0 {
			g.stack = g.stack[:n-1]
		}
		return false
	}
	return g.on()
}
