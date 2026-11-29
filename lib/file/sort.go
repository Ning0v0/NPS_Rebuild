package file

import (
	"sort"
	"sync"
)

type Pair struct {
	key        string
	cId        int
	order      string
	inletFlow  int64
	exportFlow int64
	flowLimit  int64
}

type PairList []*Pair

func (p PairList) Swap(i, j int) { p[i], p[j] = p[j], p[i] }
func (p PairList) Len() int      { return len(p) }
func (p PairList) Less(i, j int) bool {
	vi := p[i].metric()
	vj := p[j].metric()
	if p[i].order == "desc" {
		return vi < vj
	}
	return vi > vj
}

func (p *Pair) metric() int64 {
	switch p.key {
	case "InletFlow":
		return p.inletFlow
	case "ExportFlow":
		return p.exportFlow
	case "FlowLimit":
		return p.flowLimit
	default:
		return 0
	}
}

func sortClientByKey(m *sync.Map, sortKey, order string) (res []int) {
	p := make(PairList, 0)
	m.Range(func(key, value interface{}) bool {
		c := value.(*Client)
		var in, out, limit int64
		if c.Flow != nil {
			c.Flow.RLock()
			in = c.Flow.InletFlow
			out = c.Flow.ExportFlow
			limit = c.Flow.FlowLimit
			c.Flow.RUnlock()
		}
		p = append(p, &Pair{
			key:        sortKey,
			cId:        c.Id,
			order:      order,
			inletFlow:  in,
			exportFlow: out,
			flowLimit:  limit,
		})
		return true
	})
	sort.Sort(p)
	for _, v := range p {
		res = append(res, v.cId)
	}
	return
}
