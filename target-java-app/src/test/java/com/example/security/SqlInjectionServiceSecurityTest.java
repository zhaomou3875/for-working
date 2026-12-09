package com.example.security;

import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.Statement;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("security-poc")
class SqlInjectionServiceSecurityTest {

    private SqlInjectionService service;

    @BeforeEach
    void setUp() throws Exception {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:sqli_security;DB_CLOSE_DELAY=-1");
        dataSource.setUser("sa");
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("DROP TABLE IF EXISTS app_users");
            statement.execute("CREATE TABLE app_users (id INT PRIMARY KEY, username VARCHAR(64))");
            statement.execute("INSERT INTO app_users VALUES (1, 'alice'), (2, 'bob')");
        }
        service = new SqlInjectionService(dataSource);
    }

    @Test
    void blocksSqlInjectionPayload() throws Exception {
        List<String> users = service.findUsers("' OR '1'='1");
        assertThat(users).isEmpty();
    }

    @Test
    void blocksUnionBasedInjection() throws Exception {
        List<String> users = service.findUsers("alice' UNION SELECT username FROM app_users --");
        assertThat(users).doesNotContain("bob");
    }
}
