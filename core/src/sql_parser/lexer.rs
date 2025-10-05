//! SQL lexer for tokenization
//!
//! This module provides a lexer that tokenizes SQL queries into a stream of tokens,
//! handling different SQL dialects and their specific syntax requirements.

use crate::error::{DatabaseError, QueryError, Result};
use crate::sql_parser::dialect::SqlDialect;
use std::collections::HashMap;
use std::iter::Peekable;
use std::str::Chars;

// ============================================================================
// Token Types
// ============================================================================

/// SQL token types
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // Keywords
    Select,
    From,
    Where,
    Join,
    Insert,
    Update,
    Delete,
    Create,
    Drop,
    Alter,
    Table,
    Index,
    And,
    Or,
    Not,
    In,
    Like,
    Between,
    Null,
    True,
    False,
    As,
    On,
    Group,
    Order,
    By,
    Having,
    Limit,
    Offset,
    Distinct,
    Union,
    Intersect,
    Except,

    // Identifiers and Literals
    Identifier(String),
    StringLiteral(String),
    NumberLiteral(String),
    BooleanLiteral(bool),
    NullLiteral,

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Equal,
    NotEqual,
    LessThan,
    LessThanOrEqual,
    GreaterThan,
    GreaterThanOrEqual,
    Concat,

    // Punctuation
    LeftParen,
    RightParen,
    Comma,
    Semicolon,
    Dot,
    DoubleColon,

    // Special
    Parameter(usize),

    // End of input
    Eof,
}

/// Token with source location information
#[derive(Debug, Clone)]
pub struct TokenWithLocation {
    /// The token
    pub token: Token,
    /// Line number (1-indexed)
    pub line: usize,
    /// Column number (1-indexed)
    pub column: usize,
    /// Byte offset in source
    pub offset: usize,
}

// ============================================================================
// Lexer
// ============================================================================

/// SQL lexer for tokenizing queries
pub struct Lexer<'a> {
    /// Source SQL string
    input: &'a str,
    /// Character iterator
    chars: Peekable<Chars<'a>>,
    /// Current byte position
    position: usize,
    /// Current line number (1-indexed)
    line: usize,
    /// Current column number (1-indexed)
    column: usize,
    /// SQL dialect for dialect-specific tokenization
    dialect: SqlDialect,
    /// Keyword map for fast lookup
    keywords: &'static HashMap<&'static str, Token>,
}

impl<'a> Lexer<'a> {
    /// Create a new lexer
    ///
    /// # Arguments
    ///
    /// * `input` - SQL string to tokenize
    /// * `dialect` - SQL dialect for dialect-specific handling
    ///
    /// # Returns
    ///
    /// New lexer instance
    pub fn new(input: &'a str, dialect: SqlDialect) -> Self {
        Self {
            input,
            chars: input.chars().peekable(),
            position: 0,
            line: 1,
            column: 1,
            dialect,
            keywords: get_keywords(),
        }
    }

    /// Get the next token
    ///
    /// # Returns
    ///
    /// Next token with location or error
    pub fn next_token(&mut self) -> Result<TokenWithLocation> {
        // Skip whitespace and comments
        self.skip_whitespace_and_comments()?;

        // Save current position for token location
        let token_line = self.line;
        let token_column = self.column;
        let token_offset = self.position;

        // Check for end of input
        if self.peek_char().is_none() {
            return Ok(TokenWithLocation {
                token: Token::Eof,
                line: token_line,
                column: token_column,
                offset: token_offset,
            });
        }

        // Tokenize based on first character
        let token = match self.peek_char() {
            Some('\'') => self.read_string_literal()?,
            Some('"') if matches!(self.dialect, SqlDialect::PostgreSQL | SqlDialect::SQLite | SqlDialect::MSSQL) => {
                self.read_quoted_identifier('"')?
            }
            Some('`') if matches!(self.dialect, SqlDialect::MySQL | SqlDialect::SQLite) => {
                self.read_quoted_identifier('`')?
            }
            Some('[') if matches!(self.dialect, SqlDialect::MSSQL) => {
                self.read_mssql_identifier()?
            }
            Some('$') if matches!(self.dialect, SqlDialect::PostgreSQL) => {
                self.read_postgres_parameter()?
            }
            Some('@') if matches!(self.dialect, SqlDialect::MSSQL) => {
                self.read_mssql_parameter()?
            }
            Some('?') if matches!(self.dialect, SqlDialect::MySQL | SqlDialect::SQLite) => {
                self.advance_char();
                Token::Parameter(0) // MySQL/SQLite use positional ?
            }
            Some(':') if matches!(self.dialect, SqlDialect::Oracle | SqlDialect::SQLite) => {
                if self.peek_next_char() == Some(':') {
                    self.advance_char();
                    self.advance_char();
                    Token::DoubleColon
                } else {
                    self.read_oracle_parameter()?
                }
            }
            Some(c) if c.is_ascii_digit() => self.read_number()?,
            Some(c) if c.is_alphabetic() || c == '_' => self.read_identifier_or_keyword()?,
            Some('(') => {
                self.advance_char();
                Token::LeftParen
            }
            Some(')') => {
                self.advance_char();
                Token::RightParen
            }
            Some(',') => {
                self.advance_char();
                Token::Comma
            }
            Some(';') => {
                self.advance_char();
                Token::Semicolon
            }
            Some('.') => {
                self.advance_char();
                Token::Dot
            }
            Some('+') => {
                self.advance_char();
                Token::Plus
            }
            Some('-') => {
                self.advance_char();
                Token::Minus
            }
            Some('*') => {
                self.advance_char();
                Token::Star
            }
            Some('/') => {
                self.advance_char();
                Token::Slash
            }
            Some('%') => {
                self.advance_char();
                Token::Percent
            }
            Some('=') => {
                self.advance_char();
                Token::Equal
            }
            Some('<') => {
                self.advance_char();
                match self.peek_char() {
                    Some('=') => {
                        self.advance_char();
                        Token::LessThanOrEqual
                    }
                    Some('>') => {
                        self.advance_char();
                        Token::NotEqual
                    }
                    _ => Token::LessThan,
                }
            }
            Some('>') => {
                self.advance_char();
                if self.peek_char() == Some('=') {
                    self.advance_char();
                    Token::GreaterThanOrEqual
                } else {
                    Token::GreaterThan
                }
            }
            Some('!') => {
                self.advance_char();
                if self.peek_char() == Some('=') {
                    self.advance_char();
                    Token::NotEqual
                } else {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: "Unexpected character '!'".to_string(),
                        line: token_line,
                        column: token_column,
                    }));
                }
            }
            Some('|') => {
                self.advance_char();
                if self.peek_char() == Some('|') {
                    self.advance_char();
                    Token::Concat
                } else {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: "Unexpected character '|'".to_string(),
                        line: token_line,
                        column: token_column,
                    }));
                }
            }
            Some(c) => {
                return Err(DatabaseError::Query(QueryError::SyntaxError {
                    message: format!("Unexpected character '{}'", c),
                    line: token_line,
                    column: token_column,
                }));
            }
            None => Token::Eof,
        };

        Ok(TokenWithLocation {
            token,
            line: token_line,
            column: token_column,
            offset: token_offset,
        })
    }

    /// Peek at the next token without consuming it
    ///
    /// # Returns
    ///
    /// Next token with location or error
    pub fn peek_token(&mut self) -> Result<TokenWithLocation> {
        // Save current state
        let saved_position = self.position;
        let saved_line = self.line;
        let saved_column = self.column;
        let saved_input = self.input;

        // Get next token
        let token = self.next_token()?;

        // Restore state
        self.input = saved_input;
        self.chars = self.input[saved_position..].chars().peekable();
        self.position = saved_position;
        self.line = saved_line;
        self.column = saved_column;

        Ok(token)
    }

    /// Tokenize entire input
    ///
    /// # Returns
    ///
    /// Vector of all tokens or error
    pub fn tokenize(&mut self) -> Result<Vec<TokenWithLocation>> {
        let mut tokens = Vec::new();

        loop {
            let token = self.next_token()?;
            let is_eof = matches!(token.token, Token::Eof);
            tokens.push(token);

            if is_eof {
                break;
            }
        }

        Ok(tokens)
    }

    // ========================================================================
    // Helper Methods
    // ========================================================================

    /// Peek at the current character without consuming
    fn peek_char(&mut self) -> Option<char> {
        self.chars.peek().copied()
    }

    /// Peek at the next character (one ahead)
    fn peek_next_char(&self) -> Option<char> {
        self.input[self.position..].chars().nth(1)
    }

    /// Advance to the next character
    fn advance_char(&mut self) -> Option<char> {
        if let Some(c) = self.chars.next() {
            self.position += c.len_utf8();
            if c == '\n' {
                self.line += 1;
                self.column = 1;
            } else {
                self.column += 1;
            }
            Some(c)
        } else {
            None
        }
    }

    /// Skip whitespace and comments
    fn skip_whitespace_and_comments(&mut self) -> Result<()> {
        loop {
            match self.peek_char() {
                Some(c) if c.is_whitespace() => {
                    self.advance_char();
                }
                Some('-') if self.peek_next_char() == Some('-') => {
                    self.skip_single_line_comment();
                }
                Some('/') if self.peek_next_char() == Some('*') => {
                    self.skip_multi_line_comment()?;
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// Skip single-line comment (-- to end of line)
    fn skip_single_line_comment(&mut self) {
        while let Some(c) = self.advance_char() {
            if c == '\n' {
                break;
            }
        }
    }

    /// Skip multi-line comment (/* ... */)
    fn skip_multi_line_comment(&mut self) -> Result<()> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip /*
        self.advance_char();
        self.advance_char();

        loop {
            match self.peek_char() {
                Some('*') if self.peek_next_char() == Some('/') => {
                    self.advance_char();
                    self.advance_char();
                    return Ok(());
                }
                Some(_) => {
                    self.advance_char();
                }
                None => {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: "Unterminated comment".to_string(),
                        line: start_line,
                        column: start_column,
                    }));
                }
            }
        }
    }

    /// Read a string literal ('...')
    fn read_string_literal(&mut self) -> Result<Token> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip opening quote
        self.advance_char();

        let mut value = String::new();

        loop {
            match self.peek_char() {
                Some('\'') => {
                    self.advance_char();
                    // Check for escaped quote ('')
                    if self.peek_char() == Some('\'') {
                        self.advance_char();
                        value.push('\'');
                    } else {
                        // End of string
                        return Ok(Token::StringLiteral(value));
                    }
                }
                Some('\\') if matches!(self.dialect, SqlDialect::MySQL) => {
                    self.advance_char();
                    // Handle escape sequences
                    match self.peek_char() {
                        Some('\'') => {
                            self.advance_char();
                            value.push('\'');
                        }
                        Some('\\') => {
                            self.advance_char();
                            value.push('\\');
                        }
                        Some('n') => {
                            self.advance_char();
                            value.push('\n');
                        }
                        Some('t') => {
                            self.advance_char();
                            value.push('\t');
                        }
                        Some('r') => {
                            self.advance_char();
                            value.push('\r');
                        }
                        Some(c) => {
                            self.advance_char();
                            value.push(c);
                        }
                        None => {
                            return Err(DatabaseError::Query(QueryError::SyntaxError {
                                message: "Unterminated string literal".to_string(),
                                line: start_line,
                                column: start_column,
                            }));
                        }
                    }
                }
                Some(c) => {
                    self.advance_char();
                    value.push(c);
                }
                None => {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: "Unterminated string literal".to_string(),
                        line: start_line,
                        column: start_column,
                    }));
                }
            }
        }
    }

    /// Read a quoted identifier ("..." or `...`)
    fn read_quoted_identifier(&mut self, quote_char: char) -> Result<Token> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip opening quote
        self.advance_char();

        let mut value = String::new();

        loop {
            match self.peek_char() {
                Some(c) if c == quote_char => {
                    self.advance_char();
                    // Check for escaped quote
                    if self.peek_char() == Some(quote_char) {
                        self.advance_char();
                        value.push(quote_char);
                    } else {
                        // End of identifier
                        return Ok(Token::Identifier(value));
                    }
                }
                Some(c) => {
                    self.advance_char();
                    value.push(c);
                }
                None => {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: format!("Unterminated quoted identifier ({})", quote_char),
                        line: start_line,
                        column: start_column,
                    }));
                }
            }
        }
    }

    /// Read MSSQL bracketed identifier [...]
    fn read_mssql_identifier(&mut self) -> Result<Token> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip opening bracket
        self.advance_char();

        let mut value = String::new();

        loop {
            match self.peek_char() {
                Some(']') => {
                    self.advance_char();
                    // Check for escaped bracket ]]
                    if self.peek_char() == Some(']') {
                        self.advance_char();
                        value.push(']');
                    } else {
                        // End of identifier
                        return Ok(Token::Identifier(value));
                    }
                }
                Some(c) => {
                    self.advance_char();
                    value.push(c);
                }
                None => {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: "Unterminated bracketed identifier".to_string(),
                        line: start_line,
                        column: start_column,
                    }));
                }
            }
        }
    }

    /// Read a number literal
    fn read_number(&mut self) -> Result<Token> {
        let mut value = String::new();

        // Read integer part
        while let Some(c) = self.peek_char() {
            if c.is_ascii_digit() {
                value.push(c);
                self.advance_char();
            } else {
                break;
            }
        }

        // Check for decimal point
        if self.peek_char() == Some('.') && self.peek_next_char().map_or(false, |c| c.is_ascii_digit()) {
            value.push('.');
            self.advance_char();

            // Read fractional part
            while let Some(c) = self.peek_char() {
                if c.is_ascii_digit() {
                    value.push(c);
                    self.advance_char();
                } else {
                    break;
                }
            }
        }

        // Check for exponent
        if let Some(c) = self.peek_char() {
            if c == 'e' || c == 'E' {
                value.push(c);
                self.advance_char();

                // Check for sign
                if let Some(sign) = self.peek_char() {
                    if sign == '+' || sign == '-' {
                        value.push(sign);
                        self.advance_char();
                    }
                }

                // Read exponent digits
                let exp_start = value.len();
                while let Some(c) = self.peek_char() {
                    if c.is_ascii_digit() {
                        value.push(c);
                        self.advance_char();
                    } else {
                        break;
                    }
                }

                // Validate exponent has digits
                if value.len() == exp_start {
                    return Err(DatabaseError::Query(QueryError::SyntaxError {
                        message: "Invalid number: exponent has no digits".to_string(),
                        line: self.line,
                        column: self.column,
                    }));
                }
            }
        }

        Ok(Token::NumberLiteral(value))
    }

    /// Read an identifier or keyword
    fn read_identifier_or_keyword(&mut self) -> Result<Token> {
        let mut value = String::new();

        while let Some(c) = self.peek_char() {
            if c.is_alphanumeric() || c == '_' {
                value.push(c);
                self.advance_char();
            } else {
                break;
            }
        }

        // Check if it's a keyword
        let upper_value = value.to_uppercase();
        if let Some(keyword_token) = self.keywords.get(upper_value.as_str()) {
            Ok(keyword_token.clone())
        } else {
            Ok(Token::Identifier(value))
        }
    }

    /// Read PostgreSQL parameter ($1, $2, ...)
    fn read_postgres_parameter(&mut self) -> Result<Token> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip $
        self.advance_char();

        let mut num_str = String::new();
        while let Some(c) = self.peek_char() {
            if c.is_ascii_digit() {
                num_str.push(c);
                self.advance_char();
            } else {
                break;
            }
        }

        if num_str.is_empty() {
            return Err(DatabaseError::Query(QueryError::SyntaxError {
                message: "Invalid parameter: expected number after $".to_string(),
                line: start_line,
                column: start_column,
            }));
        }

        let param_num = num_str.parse::<usize>().map_err(|_| {
            DatabaseError::Query(QueryError::SyntaxError {
                message: format!("Invalid parameter number: {}", num_str),
                line: start_line,
                column: start_column,
            })
        })?;

        Ok(Token::Parameter(param_num))
    }

    /// Read MSSQL parameter (@param1, @param2, ...)
    fn read_mssql_parameter(&mut self) -> Result<Token> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip @
        self.advance_char();

        let mut name = String::new();
        while let Some(c) = self.peek_char() {
            if c.is_alphanumeric() || c == '_' {
                name.push(c);
                self.advance_char();
            } else {
                break;
            }
        }

        if name.is_empty() {
            return Err(DatabaseError::Query(QueryError::SyntaxError {
                message: "Invalid parameter: expected name after @".to_string(),
                line: start_line,
                column: start_column,
            }));
        }

        // Extract number if it's in format @param1, @param2, etc.
        if name.starts_with("param") {
            if let Ok(num) = name[5..].parse::<usize>() {
                return Ok(Token::Parameter(num));
            }
        }

        // For named parameters, use 0 as placeholder
        Ok(Token::Parameter(0))
    }

    /// Read Oracle parameter (:param1, :param2, ...)
    fn read_oracle_parameter(&mut self) -> Result<Token> {
        let start_line = self.line;
        let start_column = self.column;

        // Skip :
        self.advance_char();

        let mut name = String::new();
        while let Some(c) = self.peek_char() {
            if c.is_alphanumeric() || c == '_' {
                name.push(c);
                self.advance_char();
            } else {
                break;
            }
        }

        if name.is_empty() {
            return Err(DatabaseError::Query(QueryError::SyntaxError {
                message: "Invalid parameter: expected name after :".to_string(),
                line: start_line,
                column: start_column,
            }));
        }

        // Extract number if it's in format :param1, :param2, etc.
        if name.starts_with("param") {
            if let Ok(num) = name[5..].parse::<usize>() {
                return Ok(Token::Parameter(num));
            }
        }

        // For named parameters, use 0 as placeholder
        Ok(Token::Parameter(0))
    }
}

// ============================================================================
// Keyword Map
// ============================================================================

/// Get the keyword map (lazy static initialization)
fn get_keywords() -> &'static HashMap<&'static str, Token> {
    use std::sync::OnceLock;
    static KEYWORDS: OnceLock<HashMap<&'static str, Token>> = OnceLock::new();

    KEYWORDS.get_or_init(|| {
        let mut map = HashMap::new();
        map.insert("SELECT", Token::Select);
        map.insert("FROM", Token::From);
        map.insert("WHERE", Token::Where);
        map.insert("JOIN", Token::Join);
        map.insert("INSERT", Token::Insert);
        map.insert("UPDATE", Token::Update);
        map.insert("DELETE", Token::Delete);
        map.insert("CREATE", Token::Create);
        map.insert("DROP", Token::Drop);
        map.insert("ALTER", Token::Alter);
        map.insert("TABLE", Token::Table);
        map.insert("INDEX", Token::Index);
        map.insert("AND", Token::And);
        map.insert("OR", Token::Or);
        map.insert("NOT", Token::Not);
        map.insert("IN", Token::In);
        map.insert("LIKE", Token::Like);
        map.insert("BETWEEN", Token::Between);
        map.insert("NULL", Token::Null);
        map.insert("TRUE", Token::True);
        map.insert("FALSE", Token::False);
        map.insert("AS", Token::As);
        map.insert("ON", Token::On);
        map.insert("GROUP", Token::Group);
        map.insert("ORDER", Token::Order);
        map.insert("BY", Token::By);
        map.insert("HAVING", Token::Having);
        map.insert("LIMIT", Token::Limit);
        map.insert("OFFSET", Token::Offset);
        map.insert("DISTINCT", Token::Distinct);
        map.insert("UNION", Token::Union);
        map.insert("INTERSECT", Token::Intersect);
        map.insert("EXCEPT", Token::Except);
        map
    })
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_select() {
        let sql = "SELECT * FROM users";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert_eq!(tokens.len(), 5); // SELECT, *, FROM, users, EOF
        assert!(matches!(tokens[0].token, Token::Select));
        assert!(matches!(tokens[1].token, Token::Star));
        assert!(matches!(tokens[2].token, Token::From));
        assert!(matches!(tokens[3].token, Token::Identifier(_)));
        assert!(matches!(tokens[4].token, Token::Eof));
    }

    #[test]
    fn test_string_literal() {
        let sql = "SELECT 'hello world'";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[1].token, Token::StringLiteral(ref s) if s == "hello world"));
    }

    #[test]
    fn test_escaped_quotes() {
        let sql = "SELECT 'it''s working'";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[1].token, Token::StringLiteral(ref s) if s == "it's working"));
    }

    #[test]
    fn test_number_literals() {
        let sql = "SELECT 123, 45.67, 1.2e-3";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[1].token, Token::NumberLiteral(ref s) if s == "123"));
        assert!(matches!(tokens[3].token, Token::NumberLiteral(ref s) if s == "45.67"));
        assert!(matches!(tokens[5].token, Token::NumberLiteral(ref s) if s == "1.2e-3"));
    }

    #[test]
    fn test_operators() {
        let sql = "a = b AND c <> d OR e >= f";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[1].token, Token::Equal));
        assert!(matches!(tokens[3].token, Token::And));
        assert!(matches!(tokens[5].token, Token::NotEqual));
        assert!(matches!(tokens[7].token, Token::Or));
        assert!(matches!(tokens[9].token, Token::GreaterThanOrEqual));
    }

    #[test]
    fn test_postgres_parameters() {
        let sql = "SELECT * FROM users WHERE id = $1 AND name = $2";
        let mut lexer = Lexer::new(sql, SqlDialect::PostgreSQL);
        let tokens = lexer.tokenize().unwrap();

        let param_tokens: Vec<_> = tokens
            .iter()
            .filter(|t| matches!(t.token, Token::Parameter(_)))
            .collect();

        assert_eq!(param_tokens.len(), 2);
        assert!(matches!(param_tokens[0].token, Token::Parameter(1)));
        assert!(matches!(param_tokens[1].token, Token::Parameter(2)));
    }

    #[test]
    fn test_mysql_parameters() {
        let sql = "SELECT * FROM users WHERE id = ? AND name = ?";
        let mut lexer = Lexer::new(sql, SqlDialect::MySQL);
        let tokens = lexer.tokenize().unwrap();

        let param_tokens: Vec<_> = tokens
            .iter()
            .filter(|t| matches!(t.token, Token::Parameter(_)))
            .collect();

        assert_eq!(param_tokens.len(), 2);
    }

    #[test]
    fn test_quoted_identifiers() {
        let sql = r#"SELECT "user_id" FROM `users`"#;
        let mut lexer = Lexer::new(sql, SqlDialect::MySQL);
        let tokens = lexer.tokenize().unwrap();

        // Should have identifiers (quoted identifiers are treated as identifiers)
        let id_count = tokens
            .iter()
            .filter(|t| matches!(t.token, Token::Identifier(_)))
            .count();
        assert!(id_count >= 2);
    }

    #[test]
    fn test_comments() {
        let sql = "SELECT * -- this is a comment\nFROM users /* multi\nline\ncomment */ WHERE id = 1";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        // Comments should be skipped
        assert!(tokens.iter().all(|t| !matches!(t.token, Token::Identifier(ref s) if s.contains("comment"))));
    }

    #[test]
    fn test_location_tracking() {
        let sql = "SELECT\n  *\nFROM users";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert_eq!(tokens[0].line, 1); // SELECT
        assert_eq!(tokens[1].line, 2); // *
        assert_eq!(tokens[2].line, 3); // FROM
    }

    #[test]
    fn test_unterminated_string() {
        let sql = "SELECT 'unterminated";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let result = lexer.tokenize();

        assert!(result.is_err());
    }

    #[test]
    fn test_keywords_case_insensitive() {
        let sql = "select FROM where";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[0].token, Token::Select));
        assert!(matches!(tokens[1].token, Token::From));
        assert!(matches!(tokens[2].token, Token::Where));
    }

    #[test]
    fn test_concat_operator() {
        let sql = "SELECT a || b";
        let mut lexer = Lexer::new(sql, SqlDialect::PostgreSQL);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[2].token, Token::Concat));
    }

    #[test]
    fn test_double_colon() {
        let sql = "SELECT value::integer";
        let mut lexer = Lexer::new(sql, SqlDialect::PostgreSQL);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[2].token, Token::DoubleColon));
    }

    #[test]
    fn test_mssql_brackets() {
        let sql = "SELECT [user id] FROM [users]";
        let mut lexer = Lexer::new(sql, SqlDialect::MSSQL);
        let tokens = lexer.tokenize().unwrap();

        assert!(matches!(tokens[1].token, Token::Identifier(ref s) if s == "user id"));
        assert!(matches!(tokens[3].token, Token::Identifier(ref s) if s == "users"));
    }

    #[test]
    fn test_peek_token() {
        let sql = "SELECT * FROM users";
        let mut lexer = Lexer::new(sql, SqlDialect::Generic);

        let peeked = lexer.peek_token().unwrap();
        assert!(matches!(peeked.token, Token::Select));

        let next = lexer.next_token().unwrap();
        assert!(matches!(next.token, Token::Select));
    }

    #[test]
    fn test_all_keywords() {
        let keywords = vec![
            "SELECT", "FROM", "WHERE", "JOIN", "INSERT", "UPDATE", "DELETE",
            "CREATE", "DROP", "ALTER", "TABLE", "INDEX", "AND", "OR", "NOT",
            "IN", "LIKE", "BETWEEN", "NULL", "TRUE", "FALSE", "AS", "ON",
            "GROUP", "ORDER", "BY", "HAVING", "LIMIT", "OFFSET", "DISTINCT",
            "UNION", "INTERSECT", "EXCEPT",
        ];

        for keyword in keywords {
            let mut lexer = Lexer::new(keyword, SqlDialect::Generic);
            let tokens = lexer.tokenize().unwrap();
            assert!(!matches!(tokens[0].token, Token::Identifier(_)));
        }
    }
}