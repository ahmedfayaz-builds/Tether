pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const SE: u8 = 240;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    Will,
    Wont,
    Do,
    Dont,
    Sub,
    SubIac,
}

#[derive(Debug, Clone)]
pub struct TelnetFilter {
    state: State,
}

impl Default for TelnetFilter {
    fn default() -> Self {
        Self { state: State::Data }
    }
}

impl TelnetFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, input: &[u8], data_out: &mut Vec<u8>, wire_out: &mut Vec<u8>) {
        for &b in input {
            match self.state {
                State::Data => {
                    if b == IAC {
                        self.state = State::Iac;
                    } else {
                        data_out.push(b);
                    }
                }
                State::Iac => match b {
                    IAC => {
                        data_out.push(IAC);
                        self.state = State::Data;
                    }
                    WILL => self.state = State::Will,
                    WONT => self.state = State::Wont,
                    DO => self.state = State::Do,
                    DONT => self.state = State::Dont,
                    SB => self.state = State::Sub,
                    _ => self.state = State::Data,
                },
                State::Will => {
                    if b == OPT_ECHO || b == OPT_SGA {
                        wire_out.extend_from_slice(&[IAC, DO, b]);
                    } else {
                        wire_out.extend_from_slice(&[IAC, DONT, b]);
                    }
                    self.state = State::Data;
                }
                State::Wont | State::Dont => {
                    self.state = State::Data;
                }
                State::Do => {
                    wire_out.extend_from_slice(&[IAC, WONT, b]);
                    self.state = State::Data;
                }
                State::Sub => {
                    if b == IAC {
                        self.state = State::SubIac;
                    }
                }
                State::SubIac => {
                    if b == SE {
                        self.state = State::Data;
                    } else if b != IAC {
                        self.state = State::Sub;
                    }
                }
            }
        }
    }

    pub fn escape_input(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 8);
        for &b in data {
            if b == IAC {
                out.push(IAC);
            }
            out.push(b);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_negotiation_and_answers() {
        let mut f = TelnetFilter::new();
        let mut data = Vec::new();
        let mut wire = Vec::new();
        f.feed(
            &[b'a', IAC, WILL, OPT_ECHO, b'b', IAC, DO, 24, IAC, IAC, b'c'],
            &mut data,
            &mut wire,
        );
        assert_eq!(data, b"ab\xffc");
        assert_eq!(wire, vec![IAC, DO, OPT_ECHO, IAC, WONT, 24]);
    }

    #[test]
    fn skips_subnegotiation() {
        let mut f = TelnetFilter::new();
        let mut data = Vec::new();
        let mut wire = Vec::new();
        f.feed(
            &[IAC, SB, 31, 0, 80, 0, 24, IAC, SE, b'x'],
            &mut data,
            &mut wire,
        );
        assert_eq!(data, b"x");
        assert!(wire.is_empty());
    }

    #[test]
    fn escapes_input_iac() {
        assert_eq!(
            TelnetFilter::escape_input(&[b'a', IAC, b'b']),
            vec![b'a', IAC, IAC, b'b']
        );
    }
}
