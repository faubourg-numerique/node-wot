/********************************************************************************
 * Copyright (c) 2018 Contributors to the Eclipse Foundation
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

/**
 * HTTP Server based on http
 */

import * as fs from "fs";
import * as http from "http";
import * as https from "https";
import bauth from "basic-auth";

import Servient, {
    ProtocolServer,
    ContentSerdes,
    Helpers,
    ExposedThing,
    ProtocolHelpers,
    Form,
    OAuth2SecurityScheme,
    SecurityScheme,
    createLoggers,
} from "@node-wot/core";
import { HttpConfig, HttpForm, OAuth2ServerConfig } from "./http";
import createValidator, { Validator } from "./oauth-token-validation";
import slugify from "slugify";
import { ActionElement, EventElement, PropertyElement } from "wot-thing-description-types";
import { MiddlewareRequestHandler } from "./http-server-middleware";
import Router from "find-my-way";
import thingsRoute from "./routes/things";
import thingDescriptionRoute from "./routes/thing-description";
import propertyRoute from "./routes/property";
import actionRoute from "./routes/action";
import eventRoute from "./routes/event";
import propertiesRoute from "./routes/properties";
import propertyObserveRoute from "./routes/property-observe";

type FormTemplate = NonNullable<NonNullable<WoT.ExposedThingInit["forms"]>[number]>;

function hasOperation(form: FormTemplate, operation: string): boolean {
    return Array.isArray(form.op) ? form.op.includes(operation) : form.op === operation;
}

function matchesProtocol(form: FormTemplate, protocol: string): boolean {
    const scheme = form.href?.match(/^([a-z][a-z\d+.-]*:)/i)?.[1];
    return scheme == null || scheme.toLowerCase() === protocol;
}

function normalizeFormField(value: FormTemplate["security"]): string | string[] | undefined {
    if (!Array.isArray(value)) return value;
    return value.map((name) => {
        if (typeof name !== "string") throw new Error("Form security and scopes must contain strings");
        return name;
    });
}

function normalizeSecurity(value: FormTemplate["security"]): Form["security"] {
    const names = normalizeFormField(value);
    if (!Array.isArray(names)) return names;
    const [first, ...others] = names;
    if (first == null) throw new Error("Form security must specify at least one security definition");
    return [first, ...others];
}

const { debug, info, warn, error } = createLoggers("binding-http", "http-server");

export default class HttpServer implements ProtocolServer {
    public readonly scheme: "http" | "https";

    private readonly PROPERTY_DIR = "properties";
    private readonly ACTION_DIR = "actions";
    private readonly EVENT_DIR = "events";

    private readonly OBSERVABLE_DIR = "observable";

    private readonly port: number;
    private readonly address?: string;
    private readonly baseUri?: string;
    private readonly urlRewrite?: Record<string, string>;
    private readonly devFriendlyUri: boolean;
    private readonly supportedSecuritySchemes: string[] = ["nosec"];
    private readonly validOAuthClients: RegExp = /.*/g;
    private readonly server: http.Server | https.Server;
    private readonly middleware?: MiddlewareRequestHandler;
    private readonly things: Map<string, ExposedThing> = new Map<string, ExposedThing>();
    private servient: Servient | null = null;
    private oAuthValidator?: Validator = undefined;
    private router: Router.Instance<Router.HTTPVersion.V1>;

    constructor(config: HttpConfig = {}) {
        if (typeof config !== "object") {
            throw new Error(`HttpServer requires config object (got ${typeof config})`);
        }

        this.port = this.obtainEnvironmentPortNumber() ?? config.port ?? 8080;
        this.address = config.address;
        this.baseUri = config.baseUri;
        this.urlRewrite = config.urlRewrite;
        this.middleware = config.middleware;
        this.devFriendlyUri = config.devFriendlyUri ?? true;

        const router = Router({
            ignoreTrailingSlash: true,
            defaultRoute(req, res) {
                // url-rewrite feature in use ?
                const pathname = req.url;
                if (config.urlRewrite) {
                    const entryUrl = pathname;
                    const internalUrl = config.urlRewrite[entryUrl ?? "/"];
                    if (internalUrl) {
                        req.url = internalUrl;
                        router.lookup(req, res, this);
                        debug("[binding-http]", `URL "${entryUrl}" has been rewritten to "${pathname}"`);
                        return;
                    }
                }

                // No url-rewrite mapping found -> resource not found
                res.writeHead(404);
                res.end("Not Found");
            },
        });

        this.router = router;

        this.router.get("/", thingsRoute);
        this.router.get("/:thing", thingDescriptionRoute);
        this.router.on(["GET", "HEAD", "OPTIONS"], "/:thing/" + this.PROPERTY_DIR, propertiesRoute);
        this.router.on(["GET", "PUT", "HEAD", "OPTIONS"], "/:thing/" + this.PROPERTY_DIR + "/:property", propertyRoute);
        this.router.on(
            ["GET", "HEAD", "OPTIONS"],
            "/:thing/" + this.PROPERTY_DIR + "/:property/" + this.OBSERVABLE_DIR,
            propertyObserveRoute
        );
        this.router.on(["POST", "OPTIONS"], "/:thing/" + this.ACTION_DIR + "/:action", actionRoute);
        this.router.on(["GET", "HEAD", "OPTIONS"], "/:thing/" + this.EVENT_DIR + "/:event", eventRoute);

        // TLS
        if (config.serverKey != null && config.serverCert != null) {
            const options: https.ServerOptions = {};
            options.key = fs.readFileSync(config.serverKey);
            options.cert = fs.readFileSync(config.serverCert);
            this.scheme = "https";
            this.server = https.createServer(options, (req, res) => {
                if (this.middleware) {
                    this.middleware(req, res, () => {
                        this.handleRequest(req, res);
                    });
                } else {
                    this.handleRequest(req, res);
                }
            });
        } else {
            this.scheme = "http";
            this.server = http.createServer((req, res) => {
                if (this.middleware) {
                    this.middleware(req, res, () => {
                        this.handleRequest(req, res);
                    });
                } else {
                    this.handleRequest(req, res);
                }
            });
        }

        // Auth
        if (config.security) {
            if (config.security.length > 1) {
                // clear the default
                this.supportedSecuritySchemes = [];
            }
            for (const securityScheme of config.security) {
                switch (securityScheme.scheme) {
                    case "nosec":
                    case "basic":
                    case "digest":
                    case "bearer":
                        break;
                    case "oauth2":
                        {
                            const oAuthConfig = securityScheme as OAuth2ServerConfig;
                            this.validOAuthClients = new RegExp(oAuthConfig.allowedClients ?? ".*");
                            this.oAuthValidator = createValidator(oAuthConfig.method);
                        }
                        break;
                    default:
                        throw new Error(`HttpServer does not support security scheme '${securityScheme.scheme}`);
                }
                this.supportedSecuritySchemes.push(securityScheme.scheme);
            }
        }
    }

    private obtainEnvironmentPortNumber(): number | undefined {
        for (const portVariable of ["WOT_PORT", "PORT"]) {
            const environmentValue = process.env[portVariable];

            if (environmentValue == null) {
                continue;
            }

            const parsedPort = parseInt(environmentValue);

            if (isNaN(parsedPort)) {
                debug(`Ignoring environment variable ${portVariable} because it is not an integer.`);
                continue;
            }

            info(`HttpServer Port Overridden to ${parsedPort} by Environment Variable ${portVariable}`);
            return parsedPort;
        }

        return undefined;
    }

    public start(servient: Servient): Promise<void> {
        info(`HttpServer starting on ${this.address !== undefined ? this.address + " " : ""}port ${this.port}`);
        return new Promise<void>((resolve, reject) => {
            // store servient to get credentials
            this.servient = servient;

            // long timeout for long polling
            this.server.setTimeout(60 * 60 * 1000, () => {
                debug(`HttpServer on port ${this.getPort()} timed out connection`);
            });
            // no keep-alive because NodeJS HTTP clients do not properly use same socket due to pooling
            this.server.keepAliveTimeout = 0;

            // start promise handles all errors until successful start
            this.server.once("error", (err: Error) => {
                reject(err);
            });
            this.server.once("listening", () => {
                // once started, console "handles" errors
                this.server.on("error", (err: Error) => {
                    error(`HttpServer on port ${this.port} failed: ${err.message}`);
                });
                resolve();
            });
            this.server.listen(this.port, this.address);
        });
    }

    public stop(): Promise<void> {
        info(`HttpServer stopping on port ${this.getPort()}`);
        return new Promise<void>((resolve, reject) => {
            // stop promise handles all errors from now on
            this.server.once("error", (err: Error) => {
                reject(err);
            });
            this.server.once("close", () => {
                resolve();
            });
            this.server.close();
        });
    }

    /** returns http.Server to be re-used by other HTTP-based bindings (e.g., WebSockets) */
    public getServer(): http.Server | https.Server {
        return this.server;
    }

    public getThings(): Map<string, ExposedThing> {
        return this.things;
    }

    /** returns server port number and indicates that server is running when larger than -1  */
    public getPort(): number {
        const address = this.server?.address();

        if (typeof address === "object") {
            return address?.port ?? -1;
        }

        const port = parseInt(address);

        if (isNaN(port)) {
            return -1;
        }

        return port;
    }

    public async expose(thing: ExposedThing, tdTemplate: WoT.ExposedThingInit = {}): Promise<void> {
        if (this.getPort() !== -1) {
            const paths: string[] = [];
            // If not id is given we create the path using the title even if devFriendlyUri is false.
            // in Thing Description 1.1 id is optional
            if (this.devFriendlyUri || thing.id == null) {
                let urlPath = slugify(thing.title, { lower: true });

                // avoid URL clashes
                if (this.things.has(urlPath)) {
                    let uniqueUrlPath;
                    let nameClashCnt = 2;
                    do {
                        uniqueUrlPath = urlPath + "_" + nameClashCnt++;
                    } while (this.things.has(uniqueUrlPath));
                    urlPath = uniqueUrlPath;
                }
                paths.push(urlPath);
                debug("HttpServer on port %d exposes %s as unique '/%s'", this.getPort(), thing.name, urlPath);
            }

            if (thing.id != null) {
                paths.push(thing.id);
                debug("HttpServer on port %d exposes %s as unique '/%s'", this.getPort(), thing.name, thing.id);
            }

            if (this.scheme === "http" && Object.keys(thing.securityDefinitions).length !== 0) {
                warn(`HTTP Server will attempt to use your security schemes even if you are not using HTTPS.`);
            }

            this.fillSecurityScheme(thing);

            if (this.baseUri !== undefined) {
                for (const path of paths) {
                    info("HttpServer TD hrefs using baseUri %s and path %s", this.baseUri, path);
                    const base: string = this.baseUri.concat("/", encodeURIComponent(path));
                    this.addEndpoint(thing, tdTemplate, base);
                }
            } else {
                // fill in binding data
                for (const address of Helpers.getAddresses()) {
                    for (const path of paths) {
                        const base: string =
                            this.scheme + "://" + address + ":" + this.getPort() + "/" + encodeURIComponent(path);
                        info("HttpServer TD hrefs using address %s and path %s", address, path);
                        this.addEndpoint(thing, tdTemplate, base);
                    }
                }
            }
            for (const path of paths) {
                this.things.set(path, thing);
            }
        }
    }

    public async destroy(thingId: string): Promise<boolean> {
        debug(`HttpServer on port ${this.getPort()} destroying thingId '${thingId}'`);

        for (const [name, thing] of this.things.entries()) {
            if (thing.id === thingId) {
                this.things.delete(name);
                this.things.delete(thingId);
                info(`HttpServer successfully destroyed '${thing.title}'`);

                return true;
            }
        }

        info(`HttpServer failed to destroy thing with thingId '${thingId}'`);
        return false;
    }

    private addUrlRewriteEndpoints(form: Form, forms: Array<Form>): void {
        if (this.urlRewrite != null) {
            for (const [inUri, toUri] of Object.entries(this.urlRewrite)) {
                const endsWithToUri: boolean = form.href.endsWith(toUri);
                if (endsWithToUri) {
                    const form2 = Helpers.structuredClone(form);
                    form2.href = form2.href.substring(0, form.href.lastIndexOf(toUri)) + inUri;
                    forms.push(form2);
                    debug(`HttpServer on port ${this.getPort()} assigns urlRewrite '${form2.href}' for '${form.href}'`);
                }
            }
        }
    }

    private addForms(
        form: Form,
        forms: Form[],
        templates: (FormTemplate | undefined)[],
        mediaType: string,
        firstMediaType: boolean
    ): void {
        const protocol = new URL(form.href).protocol;
        const matchingTemplates = templates.filter(
            (template): template is FormTemplate => template != null && matchesProtocol(template, protocol)
        );
        const operations = Helpers.toStringArray(form.op);
        const scopedTemplates = matchingTemplates.filter(
            (template) =>
                (template.security != null || template.scopes != null) &&
                (template.op == null || operations.some((op) => hasOperation(template, op)))
        );
        const add = (generatedForm: Form) => {
            forms.push(generatedForm);
            this.addUrlRewriteEndpoints(generatedForm, forms);
        };
        if (scopedTemplates.length === 0) {
            add(form);
            return;
        }

        for (const op of operations) {
            const templatesForOperation = matchingTemplates.filter(
                (template) =>
                    (template.security != null ||
                        template.scopes != null ||
                        template.href != null ||
                        template.contentType != null ||
                        template.op != null) &&
                    (template.op == null || hasOperation(template, op))
            );
            for (const template of templatesForOperation.length === 0 ? [{}] : templatesForOperation) {
                // A form with an explicit media type needs to be generated only once.
                if (template.contentType != null && !firstMediaType) continue;
                add({
                    ...form,
                    op: [op],
                    contentType: template.contentType ?? mediaType,
                    security: normalizeSecurity(template.security),
                    scopes: normalizeFormField(template.scopes),
                });
            }
        }
    }

    public addEndpoint(thing: ExposedThing, tdTemplate: WoT.ExposedThingInit, base: string): void {
        const mediaTypes = ContentSerdes.get().getOfferedMediaTypes();
        for (const [mediaTypeIndex, type] of mediaTypes.entries()) {
            const firstMediaType = mediaTypeIndex === 0;
            const properties = Object.values(thing.properties);

            let allReadOnly = true;
            let allWriteOnly = true;

            for (const property of properties) {
                const readOnly: boolean = property.readOnly ?? false;
                if (!readOnly) {
                    allReadOnly = false;
                }

                const writeOnly: boolean = property.writeOnly ?? false;
                if (!writeOnly) {
                    allWriteOnly = false;
                }
            }

            if (properties.length > 0) {
                const href = base + "/" + this.PROPERTY_DIR;
                const form = new Form(href, type);
                if (allReadOnly && !allWriteOnly) {
                    form.op = ["readallproperties", "readmultipleproperties"];
                } else if (allWriteOnly && !allReadOnly) {
                    form.op = ["writeallproperties", "writemultipleproperties"];
                } else {
                    form.op = [
                        "readallproperties",
                        "readmultipleproperties",
                        "writeallproperties",
                        "writemultipleproperties",
                    ];
                }
                thing.forms ??= [];
                this.addForms(form, thing.forms, tdTemplate.forms ?? [], type, firstMediaType);
            }

            for (const [propertyName, property] of Object.entries(thing.properties)) {
                const propertyNamePattern = Helpers.updateInteractionNameWithUriVariablePattern(
                    propertyName,
                    property.uriVariables,
                    thing.uriVariables
                );
                const href = base + "/" + this.PROPERTY_DIR + "/" + propertyNamePattern;
                const form = new Form(href, type);
                ProtocolHelpers.updatePropertyFormWithTemplate(
                    form,
                    (tdTemplate.properties?.[propertyName] ?? {}) as PropertyElement
                );

                const readOnly: boolean = property.readOnly ?? false;
                const writeOnly: boolean = property.writeOnly ?? false;

                if (readOnly) {
                    form.op = ["readproperty"];
                    const hform: HttpForm = form;
                    hform["htv:methodName"] ??= "GET";
                } else if (writeOnly) {
                    form.op = ["writeproperty"];
                    const hform: HttpForm = form;
                    hform["htv:methodName"] ??= "PUT";
                } else {
                    form.op = ["readproperty", "writeproperty"];
                }

                const templates = (tdTemplate.properties?.[propertyName]?.forms ?? []).filter(
                    (template) =>
                        template.op == null ||
                        hasOperation(template, "readproperty") ||
                        hasOperation(template, "writeproperty")
                );
                this.addForms(form, property.forms, templates, type, firstMediaType);
                debug(`HttpServer on port ${this.getPort()} assigns '${href}' to Property '${propertyName}'`);

                // if property is observable add an additional form with a observable href
                if (property.observable === true) {
                    const href =
                        base +
                        "/" +
                        this.PROPERTY_DIR +
                        "/" +
                        encodeURIComponent(propertyName) +
                        "/" +
                        this.OBSERVABLE_DIR;
                    const form = new Form(href, type);
                    form.op = ["observeproperty", "unobserveproperty"];
                    form.subprotocol = "longpoll";
                    const observationTemplates = (tdTemplate.properties?.[propertyName]?.forms ?? []).filter(
                        (template) =>
                            matchesProtocol(template, new URL(href).protocol) &&
                            (hasOperation(template, "observeproperty") || hasOperation(template, "unobserveproperty"))
                    );
                    // A generated observation endpoint exposes the same value as reading the property.
                    // Use the read policy unless the Thing explicitly supplies an observation policy.
                    const readTemplates = templates
                        .filter((template) => template.op == null || hasOperation(template, "readproperty"))
                        .map((template) => ({ ...template, op: undefined }));
                    this.addForms(
                        form,
                        property.forms,
                        observationTemplates.length > 0 ? observationTemplates : readTemplates,
                        type,
                        firstMediaType
                    );
                    debug(
                        `HttpServer on port ${this.getPort()} assigns '${href}' to observable Property '${propertyName}'`
                    );
                }
            }

            for (const [actionName, action] of Object.entries(thing.actions)) {
                const actionNamePattern = Helpers.updateInteractionNameWithUriVariablePattern(
                    actionName,
                    action.uriVariables,
                    thing.uriVariables
                );
                const href = base + "/" + this.ACTION_DIR + "/" + actionNamePattern;
                const form = new Form(href, type);
                ProtocolHelpers.updateActionFormWithTemplate(
                    form,
                    (tdTemplate.actions?.[actionName] ?? {}) as ActionElement
                );
                form.op = ["invokeaction"];
                const hform: HttpForm = form;

                hform["htv:methodName"] ??= "POST";
                this.addForms(form, action.forms, tdTemplate.actions?.[actionName]?.forms ?? [], type, firstMediaType);
                debug(`HttpServer on port ${this.getPort()} assigns '${href}' to Action '${actionName}'`);
            }

            for (const [eventName, event] of Object.entries(thing.events)) {
                const eventNamePattern = Helpers.updateInteractionNameWithUriVariablePattern(
                    eventName,
                    event.uriVariables,
                    thing.uriVariables
                );
                const href = base + "/" + this.EVENT_DIR + "/" + eventNamePattern;
                const form = new Form(href, type);
                ProtocolHelpers.updateEventFormWithTemplate(
                    form,
                    (tdTemplate.events?.[eventName] ?? {}) as EventElement
                );
                form.subprotocol = "longpoll";
                form.op = ["subscribeevent", "unsubscribeevent"];
                this.addForms(form, event.forms, tdTemplate.events?.[eventName]?.forms ?? [], type, firstMediaType);
                debug(`HttpServer on port ${this.getPort()} assigns '${href}' to Event '${eventName}'`);
            }
        }
    }

    public findRequestForms(
        forms: Form[] | undefined,
        url: string | undefined,
        operation: string,
        contentType?: string
    ): number[] {
        if (forms?.some((form) => form.security != null || form.scopes != null) !== true) {
            return [ProtocolHelpers.findRequestMatchingFormIndex(forms, this.scheme, url, contentType)];
        }

        const baseUrl = this.baseUri == null ? undefined : new URL(this.baseUri);
        const normalizePath = (path: string) =>
            path.replace(/%[a-fA-F0-9]{2}/g, (escape) => escape.toUpperCase()).replace(/\/$/, "");
        const requestPath = normalizePath(new URL(url ?? "/", "http://localhost").pathname);
        const basePath = normalizePath(baseUrl?.pathname ?? "");
        const matching = forms
            .map((form, index) => ({ form, index }))
            .filter(({ form }) => {
                if (form.op != null && !Helpers.toStringArray(form.op).includes(operation)) return false;
                const href = form.href.replace(/\{[^}]*\}/g, "");
                if (!URL.canParse(href)) return false;
                const target = new URL(href);
                if (baseUrl == null) {
                    const port = target.port === "" ? (target.protocol === "https:" ? 443 : 80) : Number(target.port);
                    if (target.protocol !== `${this.scheme}:` || port !== this.getPort()) return false;
                } else if (target.origin !== baseUrl.origin) {
                    return false;
                }
                const path = normalizePath(target.pathname);
                return path === requestPath || (baseUrl != null && path === basePath + requestPath);
            });
        const mediaType = (form: Form) => ContentSerdes.getMediaType(form.contentType ?? ContentSerdes.DEFAULT);
        const preferred = ContentSerdes.getMediaType(contentType ?? ContentSerdes.DEFAULT);
        const first = matching[0]?.form;
        const selected =
            matching.some(({ form }) => mediaType(form) === preferred) || contentType != null || first == null
                ? preferred
                : mediaType(first);
        return matching.filter(({ form }) => mediaType(form) === selected).map(({ index }) => index);
    }

    public getSecuritySchemes(thing: ExposedThing, form?: Form): SecurityScheme[] {
        const names =
            form?.security == null
                ? Helpers.toStringArray(thing.security).slice(0, 1)
                : Helpers.toStringArray(form.security);
        return names.map((name) => {
            if (!Object.prototype.hasOwnProperty.call(thing.securityDefinitions, name)) return { scheme: "" };
            return thing.securityDefinitions[name];
        });
    }

    public async checkCredentials(thing: ExposedThing, req: http.IncomingMessage, form?: Form): Promise<boolean> {
        debug(`HttpServer on port ${this.getPort()} checking credentials for '${thing.id}'`);
        if (this.servient === null) {
            throw new Error("Servient not set");
        }

        const schemes = this.getSecuritySchemes(thing, form);
        if (schemes.length === 0 || (form?.scopes != null && !schemes.some((scheme) => scheme.scheme === "oauth2"))) {
            return false;
        }
        for (const scheme of schemes) {
            if (!(await this.checkSecurityScheme(thing, req, scheme, form))) return false;
        }
        return true;
    }

    private async checkSecurityScheme(
        thing: ExposedThing,
        req: http.IncomingMessage,
        thingSecurityScheme: SecurityScheme,
        form?: Form
    ): Promise<boolean> {
        if (!this.supportedSecuritySchemes.includes(thingSecurityScheme.scheme.toLowerCase())) return false;
        const credentials = this.servient?.retrieveCredentials(thing.id);
        debug(`Verifying credentials with security scheme '${thingSecurityScheme.scheme}'`);
        switch (thingSecurityScheme.scheme) {
            case "nosec":
                return true;
            case "basic": {
                const basic = bauth(req);
                if (basic === undefined) return false;
                if (credentials == null || credentials.length === 0) return false;

                const basicCredentials = credentials as { username: string; password: string }[];
                return basicCredentials.some((cred) => basic.name === cred.username && basic.pass === cred.password);
            }
            case "digest":
                return false;
            case "oauth2": {
                const oAuthScheme = thingSecurityScheme as OAuth2SecurityScheme;
                const scopes = Helpers.toStringArray(form?.scopes ?? oAuthScheme.scopes);
                let valid = false;

                if (!this.oAuthValidator) {
                    throw new Error("OAuth validator not set. Cannot validate request.");
                }

                try {
                    valid = await this.oAuthValidator.validate(
                        req,
                        scopes,
                        this.validOAuthClients,
                        form?.scopes != null
                    );
                } catch (err) {
                    // TODO: should we answer differently to the client if something went wrong?
                    error("OAuth authorization error; sending unauthorized response error");
                    error("this was possibly caused by a misconfiguration of the server");
                    error(`${err}`);
                }

                return valid;
            }
            case "Bearer":
            case "bearer": {
                if (req.headers.authorization === undefined) return false;
                // TODO proper token evaluation
                const auth = req.headers.authorization.split(" ");

                if (auth.length !== 2 || auth[0] !== "Bearer") return false;
                if (credentials == null || credentials.length === 0) return false;

                const bearerCredentials = credentials as { token: string }[];
                return bearerCredentials.some((cred) => cred.token === auth[1]);
            }
            default:
                return false;
        }
    }

    private fillSecurityScheme(thing: ExposedThing) {
        // User selected one security scheme
        if (thing.security.length > 0) {
            // multiple security schemes are deprecated we are not supporting them
            const securityScheme = Helpers.toStringArray(thing.security)[0];
            const secCandidate = Object.keys(thing.securityDefinitions).find((key) => {
                return key === securityScheme;
            });

            if (secCandidate == null) {
                throw new Error(
                    "Security scheme not found in thing security definitions. Thing security definitions: " +
                        Object.keys(thing.securityDefinitions).join(", ")
                );
            }

            const isSupported = this.supportedSecuritySchemes.find((supportedScheme) => {
                const thingScheme = thing.securityDefinitions[secCandidate].scheme;
                return thingScheme === supportedScheme.toLocaleLowerCase();
            });

            if (isSupported == null) {
                throw new Error(
                    "Servient does not support thing security schemes. Current scheme supported: " +
                        this.supportedSecuritySchemes.join(", ")
                );
            }
            // We don't need to do anything else, the user has selected one supported security scheme.
            return;
        }

        // The security array is empty – the user lets the servient choose the
        // security scheme.
        if (Object.keys(thing.securityDefinitions ?? {}).length === 0) {
            // We are using the first supported security scheme as default
            thing.securityDefinitions = {
                [this.supportedSecuritySchemes[0]]: { scheme: this.supportedSecuritySchemes[0] },
            };
            thing.security = [this.supportedSecuritySchemes[0]];
            return;
        }

        // User provided a bunch of security schemes but no thing.security
        // we select one for him. We select the first supported scheme.
        const secCandidate = Object.keys(thing.securityDefinitions).find((key) => {
            const scheme = thing.securityDefinitions[key].scheme;
            return this.supportedSecuritySchemes.includes(scheme.toLocaleLowerCase());
        });

        if (secCandidate == null) {
            throw new Error(
                "Servient does not support any of thing security schemes. Current scheme supported: " +
                    this.supportedSecuritySchemes.join(",") +
                    " thing security schemes: " +
                    Object.values(thing.securityDefinitions)
                        .map((schemeDef) => schemeDef.scheme)
                        .join(", ")
            );
        }

        thing.security = [secCandidate];
    }

    private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse) {
        const requestUri = new URL(req.url ?? "", `${this.scheme}://${req.headers.host}`);

        debug(
            `HttpServer on port ${this.getPort()} received '${req.method} ${
                requestUri.pathname
            }' from ${Helpers.toUriLiteral(req.socket.remoteAddress)}:${req.socket.remotePort}`
        );
        res.on("finish", () => {
            debug(
                `HttpServer on port ${this.getPort()} replied with '${res.statusCode}' to ${Helpers.toUriLiteral(
                    req.socket.remoteAddress
                )}:${req.socket.remotePort}`
            );
        });

        const contentTypeHeader = req.headers["content-type"];
        let contentType: string = Array.isArray(contentTypeHeader) ? contentTypeHeader[0] : contentTypeHeader;

        if (req.method === "PUT" || req.method === "POST") {
            if (!contentType) {
                // FIXME should be rejected with 400 Bad Request, as guessing is not good in M2M -> debug/testing flag to allow
                // FIXME would need to check if payload is present
                warn(
                    `HttpServer on port ${this.getPort()} received no Content-Type from ${Helpers.toUriLiteral(
                        req.socket.remoteAddress
                    )}:${req.socket.remotePort}`
                );
                contentType = ContentSerdes.DEFAULT;
            } else if (
                ContentSerdes.get().getSupportedMediaTypes().indexOf(ContentSerdes.getMediaType(contentType)) < 0
            ) {
                res.writeHead(415);
                res.end("Unsupported Media Type");
                return;
            }
        }

        this.router.lookup(req, res, this);
    }
}
