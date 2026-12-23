// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { CreateMachineInput, CreateMachineOutput } from "../models/models_0";
import { CreateMachine$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type CreateMachineCommandInputType = Omit<CreateMachineInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link CreateMachineCommand}.
 */
export interface CreateMachineCommandInput extends CreateMachineCommandInputType {}
/**
 * @public
 */
export type CreateMachineCommandOutputType = Omit<CreateMachineOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link CreateMachineCommand}.
 */
export interface CreateMachineCommandOutput extends CreateMachineCommandOutputType, __MetadataBearer {}

/**
 * Only this response contains the machine key.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, CreateMachineCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, CreateMachineCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // CreateMachineInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new CreateMachineCommand(input);
 * const response = await client.send(command);
 * // { // CreateMachineOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param CreateMachineCommandInput - {@link CreateMachineCommandInput}
 * @returns {@link CreateMachineCommandOutput}
 * @see {@link CreateMachineCommandInput} for command's `input` shape.
 * @see {@link CreateMachineCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link InternalError} (server fault)
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 * @public
 */
export class CreateMachineCommand extends command<CreateMachineCommandInput, CreateMachineCommandOutput>(
  _ep0,
  _mw0,
  "CreateMachine",
  CreateMachine$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: CreateMachineInput;
      output: CreateMachineOutput;
    };
    sdk: {
      input: CreateMachineCommandInput;
      output: CreateMachineCommandOutput;
    };
  };
}
