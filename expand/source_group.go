package expand

import (
	"strings"
)

type sourceGroup struct {
	source string
	names  []string
}

func groupBySource(items []sourcedName, seen map[sourceKey]struct{}) []sourceGroup {

	var groups []sourceGroup
	indexBySource := make(map[string]int)

	for _, item := range items {
		if seen != nil {
			key := sourceKey{source: item.source, upper: strings.ToUpper(item.name)}
			if _, dup := seen[key]; dup {
				continue
			}

			seen[key] = struct{}{}
		}

		idx, ok := indexBySource[item.source]
		if !ok {
			idx = len(groups)
			indexBySource[item.source] = idx
			groups = append(groups, sourceGroup{source: item.source})
		}

		groups[idx].names = append(groups[idx].names, item.name)
	}

	return groups
}
