//! HTTP/1.1 messages: heads, body framing and the relaying of both. `httparse` splits the lines;
//! everything that decides where a message ends is here.

pub mod body;
pub mod head;
pub mod name;
pub mod plain;
pub mod wire;
