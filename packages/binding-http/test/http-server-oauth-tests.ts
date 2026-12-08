/********************************************************************************
 * Copyright (c) 2020 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the W3C Software Notice and
 * Document License (2015-05-13) which is available at
 * https://www.w3.org/Consortium/Legal/2015/copyright-software-and-document.
 *
 * SPDX-License-Identifier: EPL-2.0 OR W3C-20150513
 ********************************************************************************/
import { suite, test } from "@testdeck/mocha";
import { should, expect } from "chai";
import { HttpServer, OAuth2ServerConfig } from "../src/http";
import { IntrospectionEndpoint, EndpointValidator } from "../src/oauth-token-validation";
import Servient, { ExposedThing } from "@node-wot/core";
import fetch from "node-fetch";
import { createServer, Server } from "http";
import { AddressInfo } from "net";
import { once } from "events";

class MockServient extends Servient {}

should();
@suite("OAuth server token validation tests")
class OAuthServerTests {
    private server!: HttpServer;
    async before() {
        const method: IntrospectionEndpoint = {
            name: "introspection_endpoint",
            endpoint: "http://localhost:4242",
        };
        const authConfig: OAuth2ServerConfig = {
            scheme: "oauth2",
            method,
        };
        this.server = new HttpServer({
            security: [authConfig],
        });

        await this.server.start(new MockServient());

        const testThing = new ExposedThing(new Servient(), {
            title: "TestOAuth",
            id: "test",
            securityDefinitions: {
                oauth2_sc: {
                    scheme: "oauth2",
                    flow: "code",
                    authorization: "https://example.com/authorization",
                    token: "https://example.com/token",
                    scopes: ["limited", "special"],
                },
            },
            security: ["oauth2_sc"],
            properties: {
                test: {
                    type: "string",
                },
            },
        });
        // eslint-disable-next-line @typescript-eslint/ban-ts-comment
        // @ts-ignore
        testThing.properties.test.forms = [];

        await this.server.expose(testThing);
    }

    async after() {
        await this.server.stop();
    }

    @test async "should configure oauth"() {
        this.server["supportedSecuritySchemes"].should.contain("oauth2");
        expect(this.server["oAuthValidator"]).to.be.instanceOf(EndpointValidator);
    }

    @test async "should call oauth validation"() {
        let called = false;

        expect(this.server["oAuthValidator"]).to.not.be.equal(undefined, "OAuth validator not set");
        this.server["oAuthValidator"]!.validate = async (token, scopes, clients) => {
            called = true;
            return true;
        };
        await fetch("http://localhost:8080/testoauth/properties/test");

        called.should.eql(true);
    }

    @test async "should send unauthorized if oauth validation fails"() {
        let called = false;

        expect(this.server["oAuthValidator"]).to.not.be.equal(undefined, "OAuth validator not set");
        this.server["oAuthValidator"]!.validate = async (token, scopes, clients) => {
            called = true;
            return false;
        };
        const response = await fetch("http://localhost:8080/testoauth/properties/test");

        called.should.eql(true);

        response.status.should.be.equal(401);
    }

    @test async "should send error if oauth validation throws"() {
        let called = false;

        expect(this.server["oAuthValidator"]).to.not.be.equal(undefined, "OAuth validator not set");
        this.server["oAuthValidator"]!.validate = async (token, scopes, clients) => {
            called = true;
            return false;
        };
        const response = await fetch("http://localhost:8080/testoauth/properties/test");

        called.should.eql(true);

        response.status.should.be.equal(401);
    }
}

describe("HTTP form security", () => {
    let introspection: Server;
    let servient: Servient;
    let origin: string;
    let thing: WoT.ExposedThing;
    let measurement = 5;

    before(async () => {
        introspection = createServer(async (req, res) => {
            let body = "";
            for await (const chunk of req) body += String(chunk);
            const scope = new URLSearchParams(body).get("token");
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ active: scope != null, scope: scope?.replace(/,/g, " "), client_id: "client" }));
        });
        introspection.listen(0, "127.0.0.1");
        await once(introspection, "listening");
        const introspectionPort = (introspection.address() as AddressInfo).port;
        const oauth: OAuth2ServerConfig = {
            scheme: "oauth2",
            method: {
                name: "introspection_endpoint",
                endpoint: `http://127.0.0.1:${introspectionPort}`,
            } as IntrospectionEndpoint,
        };
        const server = new HttpServer({
            port: 0,
            address: "127.0.0.1",
            baseUri: "https://gateway.example/devices",
            urlRewrite: { "/device/measurement-shortcut": "/form-security/properties/measurement" },
            security: [oauth, { scheme: "basic" }, { scheme: "nosec" }],
        });
        servient = new Servient();
        servient.addServer(server);
        servient.addCredentials({ "urn:test:form-security": { username: "operator", password: "pass" } });
        const WoT = await servient.start();
        origin = `http://127.0.0.1:${server.getPort()}`;
        thing = await WoT.produce({
            id: "urn:test:form-security",
            title: "form-security",
            security: "oauth",
            securityDefinitions: {
                oauth: {
                    scheme: "oauth2",
                    flow: "client",
                    token: "https://authorization.example/token",
                    scopes: ["general", "read", "read-cbor", "write", "observe", "admin", "configure", "monitor"],
                },
                operator: { scheme: "basic" },
                public: { scheme: "nosec" },
            },
            properties: {
                measurement: {
                    type: "integer",
                    observable: true,
                    forms: [
                        { op: "readproperty", contentType: "application/json", scopes: "read" },
                        { op: "readproperty", contentType: "application/cbor", scopes: "read-cbor" },
                        { op: "writeproperty", scopes: "write" },
                        { op: ["observeproperty", "unobserveproperty"], scopes: "observe" },
                    ],
                },
                description: { type: "string", readOnly: true },
            },
            actions: {
                adjust: { forms: [{ scopes: ["admin", "configure"] }] },
                reset: { forms: [{ security: ["public", "operator"] }] },
                ping: { forms: [{ security: "public" }] },
            },
            events: { notification: { data: { type: "string" }, forms: [{ scopes: "monitor" }] } },
        });
        thing.setPropertyReadHandler("measurement", async () => measurement);
        thing.setPropertyWriteHandler("measurement", async (input) => {
            measurement = Number(await input.value());
        });
        thing.setPropertyReadHandler("description", async () => "test description");
        thing.setEventSubscribeHandler("notification", async () => {
            setImmediate(() => thing.emitEvent("notification", "updated"));
        });
        for (const action of ["adjust", "reset", "ping"]) {
            thing.setActionHandler(action, async () => undefined);
        }
        await thing.expose();
    });

    after(async () => {
        await servient.shutdown();
        introspection.close();
    });

    const send = (resource: string, method: string, token?: string) =>
        fetch(`${origin}${resource}`, {
            method,
            headers: token == null ? {} : { Authorization: `Bearer ${token}` },
        });

    it("applies and advertises the scopes of the matching property operation", async () => {
        const path = "/form-security/properties/measurement";
        expect((await send(path, "GET", "general")).status).to.equal(401);
        expect((await send(path, "GET", "write")).status).to.equal(401);
        expect((await send(path, "PUT", "read")).status).to.equal(401);
        expect((await send(path, "GET", "read")).status).to.equal(200);
        const cborRequest = (token: string) =>
            fetch(`${origin}${path}`, {
                headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/cbor" },
            });
        expect((await cborRequest("read")).status).to.equal(401);
        expect((await cborRequest("read-cbor")).status).to.equal(200);
        expect((await send("/device/measurement-shortcut", "GET", "general")).status).to.equal(401);
        expect((await send("/device/measurement-shortcut", "GET", "read")).status).to.equal(200);
        const written = await fetch(`${origin}${path}`, {
            method: "PUT",
            headers: { Authorization: "Bearer write", "Content-Type": "application/json; charset=utf-8" },
            body: "12",
        });
        expect(written.status).to.equal(204);
        expect(measurement).to.equal(12);
        const td = thing.getThingDescription();
        const read = td.properties?.measurement.forms.find((form) => form.op?.includes("readproperty") === true);
        expect(read?.scopes).to.equal("read");
    });

    it("requires all form scopes for an action and applies event and observation policies", async () => {
        expect((await send("/form-security/actions/adjust", "POST", "admin")).status).to.equal(401);
        expect((await send("/form-security/actions/adjust", "POST", "admin,configure")).status).to.equal(204);
        expect((await send("/form-security/events/notification", "HEAD", "general")).status).to.equal(401);
        const notification = await fetch(`${origin}/form-security/events/notification`, {
            headers: { Authorization: "Bearer monitor" },
            signal: AbortSignal.timeout(1000),
        });
        expect(notification.status).to.equal(200);
        expect(await notification.json()).to.equal("updated");
        const observe = "/form-security/properties/measurement/observable";
        expect((await send(observe, "HEAD", "read")).status).to.equal(401);
        expect((await send(observe, "HEAD", "observe")).status).to.equal(202);
    });

    it("resolves form security overrides and inherits the Thing scheme on other forms", async () => {
        const rejected = await send("/form-security/actions/reset", "POST", "general");
        expect(rejected.status).to.equal(401);
        expect(rejected.headers.get("WWW-Authenticate")).to.match(/^Basic /);
        const accepted = await fetch(`${origin}/form-security/actions/reset`, {
            method: "POST",
            headers: { Authorization: `Basic ${Buffer.from("operator:pass").toString("base64")}` },
        });
        expect(accepted.status).to.equal(204);
        expect((await send("/form-security/actions/ping", "POST")).status).to.equal(204);
        expect((await send("/form-security/properties/description", "GET", "unknown")).status).to.equal(401);
        expect((await send("/form-security/properties/description", "GET", "general")).status).to.equal(200);
    });

    it("also checks each protected property on the aggregate route", async () => {
        const path = "/form-security/properties";
        expect((await send(path, "GET", "general")).status).to.equal(401);
        const accepted = await send(path, "GET", "general,read");
        expect(accepted.status).to.equal(200);
        expect(await accepted.json()).to.deep.equal({ measurement, description: "test description" });
    });
});
