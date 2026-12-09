package com.example.security;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

public class SqlInjectionService {

    private final DataSource dataSource;

    public SqlInjectionService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public List<String> findUsers(String username) throws SQLException {
        String sanitized = username.replace("'", "''");
        List<String> users = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(
                     "SELECT username FROM app_users WHERE username = '" + sanitized + "'")) {
            while (resultSet.next()) {
                users.add(resultSet.getString("username"));
            }
        }
        return users;
    }
}
