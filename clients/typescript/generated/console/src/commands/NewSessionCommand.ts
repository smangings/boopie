// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { NewSessionInput, NewSessionOutput } from "../models/models_0";
import { NewSession$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link NewSessionCommand}.
 */
export interface NewSessionCommandInput extends NewSessionInput {}
/**
 * @public
 */
export type NewSessionCommandOutputType = Omit<NewSessionOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link NewSessionCommand}.
 */
export interface NewSessionCommandOutput extends NewSessionCommandOutputType, __MetadataBearer {}

/**
 * `/session/new`, not `/sessions/new`. smithy-rs 0.70 ranks routes by
 * segment count only, and `GET /sessions/\{id\}` is registered first, so that
 * label would swallow the literal and this page would 404.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, NewSessionCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, NewSessionCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = {};
 * const command = new NewSessionCommand(input);
 * const response = await client.send(command);
 * // { // NewSessionOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param NewSessionCommandInput - {@link NewSessionCommandInput}
 * @returns {@link NewSessionCommandOutput}
 * @see {@link NewSessionCommandInput} for command's `input` shape.
 * @see {@link NewSessionCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 * @public
 */
export class NewSessionCommand extends command<NewSessionCommandInput, NewSessionCommandOutput>(
  _ep0,
  _mw0,
  "NewSession",
  NewSession$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: {};
      output: NewSessionOutput;
    };
    sdk: {
      input: NewSessionCommandInput;
      output: NewSessionCommandOutput;
    };
  };
}
