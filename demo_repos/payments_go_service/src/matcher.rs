use regex::Regex;

#[post("/rust/regex/compile")]
pub fn compile_rule(pattern: &str) -> Result<bool, &'static str> {
    let re = Regex::new(pattern).map_err(|_| "invalid")?;
    Ok(re.is_match("invoice-100"))
}
