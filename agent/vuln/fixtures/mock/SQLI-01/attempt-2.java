package com.example.security;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class SqlInjectionService {

    private final DataSource dataSource;

    public SqlInjectionService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public List<String> findUsers(String username) throws SQLException {
        List<String> users = new ArrayList<>();
        String sql = "SELECT username FROM app_users WHERE username = ?";
        try (Connection connection = dataSource.getConnection();
             PreparedStatement preparedStatement = connection.prepareStatement(sql)) {
            preparedStatement.setString(1, username);
            try (ResultSet resultSet = preparedStatement.executeQuery()) {
                while (resultSet.next()) {
                    users.add(resultSet.getString("username"));
                }
            }
        }
        return users;
    }
}
