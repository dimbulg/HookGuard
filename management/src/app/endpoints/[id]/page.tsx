import { EndpointExplorerPage } from "@/components/console/EndpointExplorerPage";

type PageProps = {
  params: Promise<{ id: string }>;
};

export default async function EndpointPage({ params }: PageProps) {
  const { id } = await params;
  return <EndpointExplorerPage endpointId={id} />;
}
