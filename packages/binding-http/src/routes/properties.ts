/********************************************************************************
 * Copyright (c) 2023 Contributors to the Eclipse Foundation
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
import { IncomingMessage, ServerResponse } from "http";
import { ContentSerdes, Form, Helpers, PropertyContentMap, createLoggers } from "@node-wot/core";
import { authorizeRequest, respondUnauthorized, selectAuthorizedForm } from "./common";
import HttpServer from "../http-server";

const { error } = createLoggers("binding-http", "routes", "properties");
export default async function propertiesRoute(
    this: HttpServer,
    req: IncomingMessage,
    res: ServerResponse,
    _params: { [k: string]: string | undefined }
): Promise<void> {
    if (_params.thing === undefined) {
        res.writeHead(400);
        res.end();
        return;
    }

    const thing = this.getThings().get(_params.thing);

    if (thing == null) {
        res.writeHead(404);
        res.end();
        return;
    }

    const candidates = this.findRequestForms(thing.forms, req.url, "readallproperties", ContentSerdes.DEFAULT);
    const formIndex = await authorizeRequest(this, thing, req, res, thing.forms, candidates, "GET");
    if (formIndex == null) return;

    // all properties
    if (req.method === "GET") {
        try {
            const propertyUrl = new URL(req.url ?? "/", "http://localhost").pathname.replace(/\/$/, "");
            const readable = Object.entries(thing.properties).filter(([, property]) => property.writeOnly !== true);
            const supportsRead = (form: Form) =>
                form.op == null || Helpers.toStringArray(form.op).includes("readproperty");
            const isScoped = (form: Form) => supportsRead(form) && (form.security != null || form.scopes != null);
            let propMap: PropertyContentMap;
            if (!readable.some(([, property]) => property.forms.some(isScoped))) {
                propMap = await thing.handleReadAllProperties({ formIndex: 0 });
            } else {
                // Validate every included property before invoking any handler.
                const selectedForms = new Map<string, number>();
                for (const [name, property] of readable) {
                    const url = `${propertyUrl}/${encodeURIComponent(name)}`;
                    const candidates = this.findRequestForms(
                        property.forms,
                        url,
                        "readproperty",
                        ContentSerdes.DEFAULT
                    ).filter((index) => {
                        const form = property.forms[index];
                        return (
                            form != null &&
                            supportsRead(form) &&
                            ContentSerdes.getMediaType(form.contentType ?? ContentSerdes.DEFAULT) ===
                                ContentSerdes.DEFAULT
                        );
                    });
                    if (candidates.length === 0) continue;
                    const selected = property.forms.some(isScoped)
                        ? await selectAuthorizedForm(this, thing, req, property.forms, candidates)
                        : candidates[0];
                    if (selected == null) {
                        respondUnauthorized(this, thing, req, res, property.forms, candidates);
                        return;
                    }
                    selectedForms.set(name, selected);
                }
                propMap = new Map();
                for (const [name, index] of selectedForms) {
                    propMap.set(name, await thing.handleReadProperty(name, { formIndex: index }));
                }
            }
            res.setHeader("Content-Type", ContentSerdes.DEFAULT); // contentType handling?
            res.writeHead(200);
            const recordResponse: Record<string, unknown> = {};
            for (const key of propMap.keys()) {
                // map key is always present as checked above
                const content = propMap.get(key)!;
                const value = ContentSerdes.get().contentToValue(
                    { type: ContentSerdes.DEFAULT, body: await content.toBuffer() },
                    {}
                );
                recordResponse[key] = value;
            }
            res.end(JSON.stringify(recordResponse));
        } catch (err) {
            const message = err instanceof Error ? err.message : JSON.stringify(err);

            error(`HttpServer on port ${this.getPort()} got internal error on invoke '${req.url}': ${message}`);
            res.writeHead(500);
            res.end(message);
        }
    } else if (req.method === "HEAD") {
        res.writeHead(202);
        res.end();
    }
}
