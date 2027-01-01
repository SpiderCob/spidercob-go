// Adapted from https://github.com/FIRSTdotorg/cvss-v4-calculator.
// Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package osv

import (
	"math"
	"strings"
)

func cvss4Score(vector string) float64 {
	base := map[string]string{
		"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
		"VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
	}
	extra := map[string]string{
		"E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML", "S": "XNP", "AU": "XNY",
		"R": "XAUI", "V": "XDC", "RE": "XLMH", "U": "X",
	}
	for key, allowed := range base {
		extra["M"+key] = "X" + allowed
	}
	extra["MSI"] += "S"
	extra["MSA"] += "S"
	// Provider urgency is supplemental and does not affect the score.
	for _, color := range []string{"Clear", "Green", "Amber", "Red"} {
		if strings.HasSuffix(vector, "/U:"+color) {
			vector = strings.TrimSuffix(vector, color) + "X"
			break
		}
	}
	m := vectorMetrics(vector, base, extra)
	if m == nil {
		return -1
	}
	for key := range base {
		if modified := m["M"+key]; modified != 0 && modified != 'X' {
			m[key] = modified
		}
	}
	for _, key := range []string{"E", "CR", "IR", "AR"} {
		if m[key] == 0 || m[key] == 'X' {
			m[key] = extra[key][1]
		}
	}
	vc, vi, va, sc, si, sa := m["VC"], m["VI"], m["VA"], m["SC"], m["SI"], m["SA"]
	if vc == 'N' && vi == 'N' && va == 'N' && sc == 'N' && si == 'N' && sa == 'N' {
		return 0
	}

	// The MacroVector groups metrics into equivalence classes (EQ1 through EQ6).
	eq := [6]int{2, 1, 2, 2, strings.IndexByte("APU", m["E"]), 1}
	switch {
	case m["AV"] == 'N' && m["PR"] == 'N' && m["UI"] == 'N':
		eq[0] = 0
	case m["AV"] != 'P' && (m["AV"] == 'N' || m["PR"] == 'N' || m["UI"] == 'N'):
		eq[0] = 1
	}
	if m["AC"] == 'L' && m["AT"] == 'N' {
		eq[1] = 0
	}
	if vc == 'H' && vi == 'H' {
		eq[2] = 0
	} else if vc == 'H' || vi == 'H' || va == 'H' {
		eq[2] = 1
	}
	if si == 'S' || sa == 'S' {
		eq[3] = 0
	} else if sc == 'H' || si == 'H' || sa == 'H' {
		eq[3] = 1
	}
	if (vc == 'H' && m["CR"] == 'H') || (vi == 'H' && m["IR"] == 'H') || (va == 'H' && m["AR"] == 'H') {
		eq[5] = 0
	}

	score := macroScore(eq)
	lower := func(i int) float64 {
		next := eq
		next[i]++
		return macroScore(next)
	}
	// EQ3 and EQ6 share an impact group and descend together.
	nextImpact := lower(2)
	if eq[5] == 0 {
		nextImpact = lower(5)
		if eq[2] == 0 {
			nextImpact = math.Max(nextImpact, lower(2))
		}
	}

	groups := []struct {
		keys   []string
		orders []string
		peaks  []string
		depth  int
		next   float64
	}{
		{[]string{"AV", "PR", "UI"}, []string{"NALP", "NLH", "NPA"}, [][]string{{"NNN"}, {"ANN", "NLN", "NNP"}, {"PNN", "ALP"}}[eq[0]], []int{1, 4, 5}[eq[0]], lower(0)},
		{[]string{"AC", "AT"}, []string{"LH", "NP"}, [][]string{{"LN"}, {"HN", "LP"}}[eq[1]], []int{1, 2}[eq[1]], lower(1)},
		{[]string{"VC", "VI", "VA", "CR", "IR", "AR"}, []string{"HLN", "HLN", "HLN", "HML", "HML", "HML"},
			[][][]string{
				{{"HHHHHH"}, {"HHLMMH", "HHHMMM"}},
				{{"LHHHHH", "HLHHHH"}, {"LHLHMH", "LHHHMM", "HLHMHM", "HLLMHH", "LLHHHM"}},
				{nil, {"LLLHHH"}},
			}[eq[2]][eq[5]], [3][2]int{{7, 6}, {8, 8}, {0, 10}}[eq[2]][eq[5]], nextImpact},
		{[]string{"SC", "SI", "SA"}, []string{"SHLN", "SHLN", "SHLN"}, [][]string{{"HSS"}, {"HHH"}, {"LLL"}}[eq[3]], []int{6, 5, 4}[eq[3]], lower(3)},
		{nil, nil, []string{""}, 1, lower(4)},
	}
	var total, count float64
	for _, group := range groups {
		if group.next == 0 {
			continue
		}
		for _, peak := range group.peaks {
			distance := 0
			found := true
			for i, key := range group.keys {
				step := strings.IndexByte(group.orders[i], m[key]) - strings.IndexByte(group.orders[i], peak[i])
				if step < 0 {
					found = false
					break
				}
				distance += step
			}
			if found {
				total += (score - group.next) * float64(distance) / float64(group.depth)
				count++
				break
			}
		}
	}
	if count > 0 {
		score -= total / count
	}
	return math.Round(math.Min(100, math.Max(0, score))+1e-10) / 10
}

func macroScore(eq [6]int) float64 {
	if eq[0] > 2 || eq[1] > 1 || eq[2] > 2 || eq[3] > 2 || eq[4] > 2 || eq[5] > 1 {
		return 0
	}
	return float64(cvss4MacroScores[(eq[0]*2+eq[1])*3+eq[2]][(eq[3]*3+eq[4])*2+eq[5]])
}

// Scores for each MacroVector in tenths; zero means the class does not exist.
var cvss4MacroScores = [18][18]uint8{
	{100, 99, 98, 95, 95, 92, 100, 96, 93, 87, 91, 81, 93, 90, 89, 80, 81, 68},
	{98, 95, 95, 92, 90, 84, 93, 92, 89, 81, 81, 65, 88, 80, 78, 70, 69, 48},
	{0, 92, 0, 82, 0, 72, 0, 79, 0, 69, 0, 50, 0, 69, 0, 55, 0, 27},
	{99, 97, 95, 92, 92, 85, 95, 91, 90, 83, 84, 71, 92, 81, 82, 71, 72, 53},
	{95, 93, 92, 85, 85, 73, 92, 82, 80, 72, 70, 59, 84, 70, 71, 52, 50, 30},
	{0, 86, 0, 75, 0, 52, 0, 71, 0, 52, 0, 29, 0, 63, 0, 29, 0, 17},
	{98, 95, 94, 87, 91, 81, 94, 89, 86, 74, 77, 64, 87, 75, 74, 63, 63, 49},
	{94, 89, 88, 77, 76, 67, 86, 76, 74, 58, 59, 50, 72, 57, 57, 52, 52, 25},
	{0, 83, 0, 70, 0, 54, 0, 65, 0, 58, 0, 26, 0, 53, 0, 21, 0, 13},
	{95, 90, 88, 76, 76, 70, 90, 77, 75, 62, 61, 53, 77, 66, 68, 59, 52, 30},
	{89, 78, 76, 67, 62, 58, 74, 59, 57, 57, 47, 23, 61, 52, 57, 29, 24, 16},
	{0, 71, 0, 59, 0, 30, 0, 58, 0, 26, 0, 15, 0, 23, 0, 13, 0, 6},
	{93, 87, 86, 72, 75, 58, 86, 74, 74, 61, 56, 34, 70, 54, 52, 40, 40, 22},
	{85, 75, 74, 55, 62, 51, 72, 57, 55, 41, 46, 19, 53, 36, 34, 19, 19, 8},
	{0, 64, 0, 51, 0, 20, 0, 47, 0, 21, 0, 11, 0, 24, 0, 9, 0, 4},
	{88, 75, 73, 53, 60, 50, 73, 55, 59, 40, 41, 20, 54, 43, 45, 22, 20, 11},
	{75, 55, 58, 45, 40, 21, 61, 51, 48, 18, 20, 9, 46, 18, 17, 7, 8, 2},
	{0, 53, 0, 24, 0, 14, 0, 24, 0, 12, 0, 5, 0, 10, 0, 3, 0, 1},
}
