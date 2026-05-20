
/*
 * Copyright 2018 Confluent Inc.
 *
 * Licensed under the Confluent Community License (the "License"); you may not use
 * this file except in compliance with the License.  You may obtain a copy of the
 * License at
 *
 * http://www.confluent.io/confluent-community-license
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OF ANY KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations under the License.
 */

package  it.yourorg.security;

import java.util.Map;
import org.apache.kafka.common.Configurable;
import io.confluent.connect.jdbc.util.JdbcCredentialsProvider;
// Alcune versioni espongono questa classe helper; in caso contrario crea tu un semplice record/POJO.
import io.confluent.connect.jdbc.util.JdbcCredentials; 
import io.confluent.connect.jdbc.util.BasicJdbcCredentials;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class DefaultJdbcCredentialsProvider implements JdbcCredentialsProvider, Configurable {
 private static final Logger log = LoggerFactory.getLogger(DefaultJdbcCredentialsProvider.class);
  private static final String DB_USERNAME_CONFIG = "connection.user";
  private static final String DB_PASSWORD_CONFIG = "connection.password";
  String username;
  String password;

  @Override
  public JdbcCredentials getJdbcCredentials() {
    log.info("Starting DefaultJdbcCredentialsProvider");
    return new BasicJdbcCredentials(username, password);
  }

  @Override
  public void configure(Map<String, ?> map) {
    username = (String) map.get(DB_USERNAME_CONFIG);
    password = (String) map.get(DB_PASSWORD_CONFIG);
  }
}
