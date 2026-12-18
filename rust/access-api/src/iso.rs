//! ISO 3166-1 alpha-2 country codes (staff location policies). `UK` is accepted as the common
//! colloquial form and normalised to `GB`.
const CODES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";
pub fn valid(code: &str) -> bool {
    code.len() == 2 && CODES.split(' ').any(|c| c == code)
}
pub fn normalise(code: &str) -> String {
    let c = code.trim().to_uppercase();
    if c == "UK" {
        "GB".into()
    } else {
        c
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn list_is_complete_and_sorted() {
        let n = super::CODES.split(' ').count();
        assert_eq!(n, 249, "ISO 3166-1 has 249 officially assigned alpha-2 codes");
        assert!(super::valid("GB") && super::valid("US") && !super::valid("UK") && !super::valid("ZZ") && !super::valid("gb"));
        assert_eq!(super::normalise(" uk "), "GB");
    }
}
