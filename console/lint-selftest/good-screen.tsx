// src/features/example/Example.tsx breaks nothing
import { useParams } from "react-router";

import { useSession } from "#api";
import { Button, Text } from "#ui";

import { helper } from "./helper";

export function Example() {
  const { id } = useParams();
  const session = useSession();
  return (
    <Text>
      {id} {session.client.name}
      <Button label={helper()} onPress={helper} />
    </Text>
  );
}
