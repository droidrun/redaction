package redaction

import "slices"

func luhn(value []uint16) bool {
	sum, doubled := 0, false
	for _, unit := range slices.Backward(value) {
		if !digitSet.has(unit) {
			continue
		}
		n := int(unit - '0')
		if doubled {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		doubled = !doubled
	}
	return sum%10 == 0
}

// macAddress accepts exactly 12 hexadecimal digits, not the all-zero or the broadcast address (SPEC 5.9).
func macAddress(value []uint16) bool {
	count := 0
	zeros, ones := true, true
	for _, unit := range value {
		switch unit {
		case ':', '-', '.':
			continue
		case '0':
			ones = false
		case 'f', 'F':
			zeros = false
		default:
			zeros, ones = false, false
		}
		count++
	}
	return count == 12 && !zeros && !ones
}

func numericFragment(units []uint16, value span, mode string) bool {
	var before, after uint16
	if value.start > 0 {
		before = units[value.start-1]
	}
	if value.end < len(units) {
		after = units[value.end]
	}
	digitBefore := digitSet.hasAt(units, value.start-2)
	digitAfter := digitSet.hasAt(units, value.end+1)
	if mode == "run" {
		return before == '+' || before == '.' || before == '-' || (before == ' ' && digitBefore) ||
			((after == ' ' || after == '.' || after == '-') && digitAfter)
	}
	separator := func(unit uint16) bool { return unit == '-' || unit == '.' || unit == '/' || unit == ':' }
	return (separator(before) && digitBefore) || (separator(after) && digitAfter)
}

func calendarDate(value, tail []uint16) bool {
	if len(value) >= 2 && value[0]|0x20 == 'g' && value[1] == '-' {
		value = value[2:]
	}
	if len(value) != 4 && len(value) != 8 {
		return false
	}
	if !((value[0] == '1' && value[1] == '9') || (value[0] == '2' && value[1] == '0')) ||
		!digitSet.has(value[2]) || !digitSet.has(value[3]) {
		return false
	}
	monthDay := func(month, day []uint16) bool {
		if !digitSet.has(month[0]) || !digitSet.has(month[1]) || !digitSet.has(day[0]) || !digitSet.has(day[1]) {
			return false
		}
		m, d := 10*(month[0]-'0')+month[1]-'0', 10*(day[0]-'0')+day[1]-'0'
		return 1 <= m && m <= 12 && 1 <= d && d <= 31
	}
	if len(value) == 8 {
		return monthDay(value[4:6], value[6:8])
	}
	return len(tail) >= 6 && (tail[0] == '-' || tail[0] == '/' || tail[0] == '.') &&
		tail[0] == tail[3] && monthDay(tail[1:3], tail[4:6])
}
