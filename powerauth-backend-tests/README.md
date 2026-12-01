# PowerAuth End-To-End Tests

PowerAuth backend end-to-end tests cover testing of the PowerAuth protocol using functionality from following components:
- [powerauth-crypto](https://github.com/wultra/powerauth-crypto)
- [powerauth-server](https://github.com/wultra/powerauth-server)
- [powerauth-restful-integration](https://github.com/wultra/powerauth-restful-integration)
- [powerauth-cmd-tool](https://github.com/wultra/powerauth-cmd-tool)
- [enrollment-server](https://github.com/wultra/enrollment-server)

_Note: most of the above listed components contain unit tests, however such low level tests do not cover possible defects found when testing the solution as a whole, which is why this project was introduced._

## Supported Java Versions

We recommend to use one of the LTS releases of Java for running the tests: 17.

## Building a Release Version of PowerAuth Backends

The release version of PowerAuth stack can be built easily using following commend for each component:

`mvn clean package`

You can find the resulting jar files and war files in the `target` folder. The build succeeds because all necessary libraries are deployed to public Maven repositories through the OSS Sonatype service.

## Building a Development Version of PowerAuth Backends

Things get a bit more complicated when building a development version of the stack, because there are many internal dependencies which need to be satisfied when building the final artifacts.

Clone the following repositories and use the default `develop` branch to build the latest version of the PowerAuth stack.

| Repository | Command | Result |
|---|---|---|
| https://github.com/wultra/java-core | `mvn clean install` | the libraries are installed into local maven repository (.m2 folder) |
| https://github.com/wultra/powerauth-crypto | `mvn clean install` | the libraries are installed into local maven repository (.m2 folder) |
| https://github.com/wultra/powerauth-server | `mvn clean install` | the libraries are installed into local maven repository (.m2 folder) and the PowerAuth server artifact is available in `powerauth-java-server/target` |
| https://github.com/wultra/powerauth-restful-integration | `mvn clean install` | the libraries are installed into local maven repository (.m2 folder) |
| https://github.com/wultra/enrollment-server | `mvn clean install` | the Enrollment Server artifacts are available in `enrollment-server/target` and `enrollment-server-onboarding/target` |
| https://github.com/wultra/powerauth-cmd-tool | `mvn clean install` | the libraries are installed into local maven repository (.m2 folder) |

## Deploying PowerAuth Components

We assume the tests will run on a local Tomcat instance. If you prefer to use Docker for running the server components, you can use the [PowerAuth Docker project](https://github.com/wultra/powerauth-docker). Do not run the applications directly from command line using `java -jar` command, this is not supported.

1. Copy the previously built war files `powerauth-java-server.war` and `enrollment-server.war` into the `webapps` folder of Tomcat.

2. Run the DDL scripts for these two components:
 - [PowerAuth server DDL scripts](https://github.com/wultra/powerauth-server/tree/develop/docs/sql)
 - [Enrollment server DDL scripts](https://github.com/wultra/enrollment-server/tree/develop/docs/sql)

_Note: if you want to avoid additional configuration, use database, schema and user `powerauth` when setting up the database._ 

3. Configure the components using the `conf/Catalina/localhost` folder of Tomcat:

File `powerauth-java.server.xml`:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<Context>
    <Parameter name="spring.datasource.url" value="jdbc:postgresql://localhost:5432/powerauth"/>
    <Parameter name="spring.datasource.username" value="powerauth"/>
    <Parameter name="spring.datasource.password" value="[PASSWORD]"/>
</Context>
```

File `enrollment-server.xml`:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<Context>
    <Parameter name="spring.datasource.url" value="jdbc:postgresql://localhost:5432/powerauth"/>
    <Parameter name="spring.datasource.username" value="powerauth"/>
    <Parameter name="spring.datasource.password" value="[PASSWORD]"/>
    <Parameter name="spring.jpa.database-platform" value="org.hibernate.dialect.PostgreSQLDialect"/>
    <Parameter name="powerauth.service.url" value="http://localhost:8080/powerauth-java-server/rest"/>
    <Parameter name="enrollment-server.activation-spawn.enabled" value="true"/>
    <Parameter name="enrollment-server.onboarding-process.enabled" value="true"/>
    <Parameter name="enrollment-server.identity-verification.enabled" value="true"/>
</Context>
```

Once you start the Tomcat server, you should see both applications up and running. You can check the services on following URLs:

- PowerAuth server URL: http://localhost:8080/powerauth-java-server
- Enrollment server URL: http://localhost:8080/enrollment-server

## Test Configuration

If you are running the tests locally with default configuration, there is no need to change the configuration, it should just work.

When deploying on the server, change the following parameters:

```properties
# PowerAuth service URL
powerauth.rest.url=http://localhost:8080/powerauth-java-server/rest

# Standard RESTful integration service URL
powerauth.integration.service.url=http://localhost:8080/enrollment-server

# Customized enrollment service URL
powerauth.enrollment.service.url=http://localhost:8080/enrollment-server
```

_Note: The tests run against the vanilla enrollment server (repository `https://github.com/wultra/enrollment-server`). The endpoints for the encryption tests are served by the test application itself._

Onboarding and identity verification tests read OTP codes and adapter requests from the onboarding adapter mock (WireMock, module `enrollment-server-onboarding-adapter-mock` of the enrollment server):

```properties
powerauth.enrollment-onboarding.adapter-mock.url=http://localhost:58090
```

Onboarding and identity verification tests are enabled by default. Disable them on an environment without enrollment-server-onboarding and the onboarding adapter mock:

```properties
powerauth.test.onboarding.enabled=false
```

Tests creating an activation of the `IDENTITY` type through a custom activation provider supporting onboarding processes are disabled by default.
Enable them only on an environment where such a provider is deployed:

```properties
powerauth.test.onboarding.custom-activation.enabled=true
```

In case authentication is enabled on the server, you can configure it using following properties (disabled by default):
```properties
powerauth.service.security.clientToken=
powerauth.service.security.clientSecret=
```


### OIDC Activation

OpenID Connect activation requires the provider configuration.
If the properties are not filled, the test is ignored.
Also a database entry must exist in the table `pa_application_config` with a config key `oauth2_providers` and appropriate config values.

```properties
# OIDC activation
powerauth.test.activation.oidc.username=
powerauth.test.activation.oidc.password=
powerauth.test.activation.oidc.providerId=
powerauth.test.activation.oidc.sub=
```


## Running Tests from Console

You can simply run the tests using Maven in folder `powerauth-backend-tests`:

```shell
mvn clean package
```

## Running Tests from IntelliJ IDEA

You can run the tests from IntelliJ IDEA by righ-clicking on the `com.wultra.security.powerauth.test` package in the `test` folder of `powerauth-backend-tests` and choosing the `Run ...` action. In case tests fail because of missing classes, compile them using the `clean` and `compile` actions in the `Maven` window.
